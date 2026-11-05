//! `inspect_method`: one method's register layout and a window of its instructions.
//!
//! Ports `InspectMethod.inspect` and `compactInspectMethod`. Method lookup, decoding, and instruction
//! text live in [`super::disasm`]; this module owns the request validation and the instruction
//! selection (sequential pages, a window around an offset, regex hits with context).
//!
//! The JSON result always carries `instruction_details` (the JVM adds them only for the JSON format; the
//! compact output ignores them). `enum_cases` annotates switch cases with enum constant names through
//! [`super::enum_cases`], the port of `EnumCaseResolver`.

use super::regex_compat::CompatRegex;
use serde_json::{Map, Value, json};

use super::disasm::{
    Disassembly, is_valid_class_descriptor, is_valid_method_signature, method_access_flag_names, resolve_class,
    resolve_method, split_method_arguments,
};
use crate::server::Ctx;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, trim_trailing_newline};

pub(crate) const DEFAULT_LIMIT: i64 = 32;
pub(crate) const DEFAULT_FOCUSED_LIMIT: i64 = 20;
pub(crate) const DEFAULT_CONTEXT_LINES: i32 = 5;
pub(crate) const MAX_LIMIT: i64 = 500;

/// An `InspectMethod.Request`.
pub(crate) struct Request {
    pub class_descriptor: String,
    pub method_signature: String,
    pub around_offset: Option<i32>,
    pub limit: Option<i32>,
    pub cursor: Option<i32>,
    pub pattern: Option<String>,
    pub context_lines: i32,
    pub all: bool,
    pub enum_cases: bool,
}

/// A half-open range of instruction indexes.
#[derive(Clone, Copy)]
struct Slice {
    first: usize,
    last: usize,
}

impl Slice {
    fn contains(&self, index: usize) -> bool {
        index >= self.first && index < self.last
    }
}

struct Selection {
    slices: Vec<Slice>,
    next_cursor: Option<String>,
}

fn invalid(code: &str, message: &str, recovery: &str) -> Failure {
    Failure::new(code, message, recovery)
}

/// The DEX file and bytecode-bearing method `InspectMethod.inspect` resolves for `class_descriptor` and
/// `method_signature`, with the same failures. Shared by the commands that reuse it (`stack`, `verify_hook`).
pub(crate) fn locate_method<'a>(
    loaded: &'a crate::server::apk::LoadedApk,
    apk: &str,
    class_descriptor: &str,
    method_signature: &str,
) -> Result<(&'a reseam_dex::DexFile, super::disasm::MethodEntry), Failure> {
    let class = resolve_class(loaded, class_descriptor, apk)?;
    let dex = loaded.dex(class);
    let entry = resolve_method(dex, class.index, class_descriptor, method_signature)?;
    if !entry.has_bytecode() {
        return Err(invalid(
            "METHOD_NO_IMPLEMENTATION",
            &format!(
                "Method '{method_signature}' in class '{class_descriptor}' has no inspectable bytecode implementation."
            ),
            "Choose a concrete, non-native method with a DEX code item.",
        ));
    }
    Ok((dex, entry))
}

/// `inspect_method`. Reads the arguments in the order `dispatchInspectMethod` does.
pub fn inspect_method(ctx: &Ctx, args: &Args) -> CommandResult {
    let (class_descriptor, method_signature) = split_method_arguments(args, None, &["method_signature", "method"])?;
    let apk = args.required_string(&["apk"])?;
    let around_offset = args.optional_int("around_offset")?;
    let limit = args.optional_int("limit")?;
    let cursor = args.optional_int("cursor")?;
    let pattern = args.optional_string(&["pattern", "filter"])?;
    let context_lines = match args.optional_int("context_lines")? {
        Some(value) => value,
        None => args.optional_int("context")?.unwrap_or(DEFAULT_CONTEXT_LINES),
    };
    let all = args.boolean("all", false)?;
    let enum_cases = args.boolean("enum_cases", false)?;
    let request = Request {
        class_descriptor,
        method_signature,
        around_offset,
        limit,
        cursor,
        pattern,
        context_lines,
        all,
        enum_cases,
    };
    let matcher = validate(&request)?;

    let loaded = ctx.repo.load(&apk)?;
    let class = resolve_class(&loaded, &request.class_descriptor, &apk)?;
    let dex = loaded.dex(class);
    let entry = resolve_method(dex, class.index, &request.class_descriptor, &request.method_signature)?;
    if !entry.has_bytecode() {
        return Err(invalid(
            "METHOD_NO_IMPLEMENTATION",
            &format!(
                "Method '{}' in class '{}' has no inspectable bytecode implementation.",
                request.method_signature, request.class_descriptor
            ),
            "Choose a concrete, non-native method with a DEX code item.",
        ));
    }
    let mut disassembly = Disassembly::new(dex, &request.class_descriptor, &entry, request.all)?;
    if request.enum_cases && disassembly.has_switch() {
        annotate_enum_cases(&loaded, dex, &entry, &request.class_descriptor, &mut disassembly)?;
    }
    inspect_decoded(&request, &disassembly, matcher.as_ref(), entry.flags)
}

/// `buildBranchLabels`' enum annotation: the enum constant name of each switch case, resolved across the
/// whole APK.
fn annotate_enum_cases<'a>(
    loaded: &crate::server::apk::LoadedApk,
    dex: &reseam_dex::DexFile,
    entry: &super::disasm::MethodEntry,
    class: &str,
    disassembly: &mut Disassembly<'a>,
) -> Result<(), Failure> {
    let mut resolver = super::enum_cases::Resolver::new(loaded);
    for (payload_offset, switch_offset) in disassembly.switch_sources() {
        let Some(switch_index) = disassembly.insns().iter().position(|insn| insn.offset == switch_offset) else {
            continue;
        };
        let names = resolver
            .names_for_switch(dex, entry, class, disassembly.insns(), switch_index)
            .map_err(|failure| {
                disassembly.inspection_failure(
                    switch_offset,
                    &format!("Could not resolve enum switch cases: {}", failure.message),
                )
            })?;
        disassembly.set_enum_names(payload_offset, names);
    }
    Ok(())
}

/// Runs the selection and rendering half of `InspectMethod.inspect` on a decoded method.
pub(crate) fn inspect_decoded(
    request: &Request,
    disassembly: &Disassembly<'_>,
    matcher: Option<&CompatRegex>,
    method_flags: u32,
) -> CommandResult {
    let count = disassembly.len();
    let limit: i64 = if request.all {
        i64::from(i32::MAX)
    } else {
        match request.limit {
            Some(limit) => i64::from(limit).min(MAX_LIMIT),
            None if request.around_offset.is_some() => DEFAULT_FOCUSED_LIMIT,
            None => DEFAULT_LIMIT,
        }
    };

    let focus_index = request.around_offset.and_then(|offset| {
        if count == 0 {
            return None;
        }
        let offset = i64::from(offset);
        let exact = (0..count).find(|index| i64::from(disassembly.insn(*index).offset) == offset);
        Some(exact.unwrap_or_else(|| {
            (0..count).rev().find(|index| i64::from(disassembly.insn(*index).offset) <= offset).unwrap_or(0)
        }))
    });

    let selection = match matcher {
        Some(matcher) => {
            let slices = find_pattern_slices(disassembly, matcher, request.context_lines)?;
            select_pattern_instructions(count, slices, focus_index, request.cursor, limit, request)?
        }
        None => {
            let range = match focus_index {
                Some(focus) => focused_range(count, focus, limit),
                None => sequential_range(count, request.cursor.unwrap_or(0), limit, request)?,
            };
            let next_cursor =
                if focus_index.is_none() && range.last < count { Some(range.last.to_string()) } else { None };
            Selection { slices: vec![range], next_cursor }
        }
    };

    let layout = disassembly.layout();
    let compact_receiver = layout.compact_receiver();
    let compact_params = layout.compact_params();
    let focus = focus_index
        .filter(|index| selection.slices.iter().any(|slice| slice.contains(*index)))
        .map(|index| (index, disassembly.insn(index).offset));

    let mut instructions: Vec<String> = Vec::new();
    for (position, slice) in selection.slices.iter().enumerate() {
        if position > 0 {
            instructions.push("---".to_string());
        }
        for index in slice.first..slice.last {
            instructions.push(disassembly.text(index, Some(index) == focus_index)?);
        }
    }
    let mut details = Vec::new();
    for slice in &selection.slices {
        for index in slice.first..slice.last {
            details.push(disassembly.detail(index)?);
        }
    }

    let class_descriptor = request.class_descriptor.as_str();
    let signature = disassembly.signature();

    let mut compact = String::new();
    compact.push_str(&format!("# method {class_descriptor}->{signature}\n"));
    compact.push_str(&format!(
        "# registers: total={} params={} locals={}\n",
        layout.register_count,
        layout.parameter_register_count,
        layout.register_count - layout.parameter_register_count
    ));
    if let Some(receiver) = &compact_receiver {
        compact.push_str(&format!("# receiver: {receiver}\n"));
    }
    for param in &compact_params {
        compact.push_str(&format!("# param: {param}\n"));
    }
    for text in &instructions {
        compact.push_str(text);
        compact.push('\n');
    }
    if let Some(next) = &selection.next_cursor {
        compact.push_str(&format!("# next_cursor: {next}\n"));
    }
    let compact = trim_trailing_newline(compact);

    let mut registers = Map::new();
    registers.insert("total".into(), json!(layout.register_count));
    registers.insert("parameters".into(), json!(layout.parameter_register_count));
    registers.insert("locals".into(), json!(layout.register_count - layout.parameter_register_count));
    registers.insert("receiver".into(), compact_receiver.map_or(Value::Null, Value::String));
    registers.insert("params".into(), json!(compact_params));
    let mut structured = Map::new();
    structured.insert("format".into(), json!("compact"));
    structured.insert(
        "method".into(),
        json!({
            "class": class_descriptor,
            "signature": signature,
            "access_flags": method_access_flag_names(method_flags),
            "registers": Value::Object(registers),
        }),
    );
    structured.insert("instructions".into(), json!(instructions));
    structured.insert("instruction_details".into(), Value::Array(details));
    if let Some((index, offset)) = focus {
        structured.insert(
            "focus".into(),
            json!({
                "code_offset": offset,
                "code_offset_hex": format!("0x{offset:04x}"),
                "instruction_index": index,
            }),
        );
    }
    if let Some(next) = selection.next_cursor {
        structured.insert("next_cursor".into(), json!(next));
    }
    Ok(DispatchResult::new(Value::Object(structured), compact))
}

/// `InspectMethod.validateRequest`; returns the compiled `pattern`.
pub(crate) fn validate(request: &Request) -> Result<Option<CompatRegex>, Failure> {
    if !is_valid_class_descriptor(&request.class_descriptor) {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "class_descriptor must be a valid class descriptor.",
            "Use a descriptor such as Lcom/example/Renderer;.",
        ));
    }
    if !is_valid_method_signature(&request.method_signature) {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "method_signature must be a method name or use name(parameter-descriptors)return-descriptor format.",
            "Use a method name such as render, or an exact value such as render(Landroid/content/Context;)V.",
        ));
    }
    if request.limit.is_some_and(|limit| limit < 1) {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "limit must be at least 1.",
            &format!("Use a positive limit; values above {MAX_LIMIT} are clamped."),
        ));
    }
    if request.around_offset.is_some_and(|offset| offset < 0) {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "around_offset must be a non-negative Dalvik code-unit offset.",
            "Use an exact non-negative code_offset or omit around_offset.",
        ));
    }
    if request.cursor.is_some_and(|cursor| cursor < 0) {
        return Err(invalid(
            "INVALID_CURSOR",
            "cursor must be a non-negative instruction index.",
            "Restart sequential pagination from the first page by omitting cursor.",
        ));
    }
    if request.around_offset.is_some() && request.cursor.is_some() {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "around_offset and cursor are mutually exclusive.",
            "Use around_offset for a focused view or cursor for sequential pagination, not both.",
        ));
    }
    if request.context_lines < 0 {
        return Err(invalid(
            "INVALID_ARGUMENT",
            "context_lines must be non-negative.",
            "Use zero or a positive number of instruction context lines.",
        ));
    }
    request.pattern.as_deref().map(compile_pattern).transpose()
}

/// Compiles `pattern` case-insensitively, falling back to `fancy_regex` for Java-only syntax.
pub(crate) fn compile_pattern(pattern: &str) -> Result<CompatRegex, Failure> {
    CompatRegex::new(pattern, true).map_err(|message| {
        Failure::new(
            "INVALID_ARGUMENT",
            message,
            "Correct the regular expression or use a plain substring pattern.",
        )
    })
}

/// `InspectMethod.findPatternSlices`: the merged windows of `context_lines` around every matching instruction.
fn find_pattern_slices(
    disassembly: &Disassembly<'_>,
    pattern: &CompatRegex,
    context_lines: i32,
) -> Result<Vec<Slice>, Failure> {
    let count = disassembly.len();
    let mut slices: Vec<Slice> = Vec::new();
    let context = i64::from(context_lines);
    for index in 0..count {
        if !disassembly.matches(index, pattern)? {
            continue;
        }
        let first = (index as i64 - context).max(0) as usize;
        let last = (count as i64).min(index as i64 + context + 1) as usize;
        match slices.last_mut() {
            Some(previous) if first <= previous.last => previous.last = previous.last.max(last),
            _ => slices.push(Slice { first, last }),
        }
    }
    Ok(slices)
}

fn invalid_cursor(cursor: i64, request: &Request) -> Failure {
    invalid(
        "INVALID_CURSOR",
        &format!(
            "cursor {cursor} is past the end of '{}->{}'.",
            request.class_descriptor, request.method_signature
        ),
        "Restart sequential pagination from the first page by omitting cursor.",
    )
}

/// `InspectMethod.selectPatternInstructions`.
fn select_pattern_instructions(
    count: usize,
    slices: Vec<Slice>,
    focus_index: Option<usize>,
    cursor: Option<i32>,
    limit: i64,
    request: &Request,
) -> Result<Selection, Failure> {
    let requested = i64::from(cursor.unwrap_or(0));
    if requested > count as i64 {
        return Err(invalid_cursor(requested, request));
    }
    let requested = requested as usize;
    let focused = focus_index.map(|focus| focused_range(count, focus, limit));
    let clipped: Vec<Slice> = slices
        .iter()
        .filter_map(|slice| {
            let first = slice.first.max(requested).max(focused.map_or(0, |range| range.first));
            let last = slice.last.min(focused.map_or(count, |range| range.last));
            (first < last).then_some(Slice { first, last })
        })
        .collect();
    if focused.is_some() {
        return Ok(Selection { slices: clipped, next_cursor: None });
    }
    let limited = limit_slices(&clipped, limit);
    let total: usize = clipped.iter().map(|slice| slice.last - slice.first).sum();
    let selected: usize = limited.iter().map(|slice| slice.last - slice.first).sum();
    let next_cursor = if selected < total { limited.last().map(|slice| slice.last.to_string()) } else { None };
    Ok(Selection { slices: limited, next_cursor })
}

fn limit_slices(slices: &[Slice], limit: i64) -> Vec<Slice> {
    let mut remaining = limit as usize;
    let mut limited = Vec::with_capacity(slices.len());
    for slice in slices {
        if remaining == 0 {
            break;
        }
        let take = (slice.last - slice.first).min(remaining);
        limited.push(Slice { first: slice.first, last: slice.first + take });
        remaining -= take;
    }
    limited
}

/// `InspectMethod.focusedRange`: a window of `limit` instructions centred on `focus`.
fn focused_range(count: usize, focus: usize, limit: i64) -> Slice {
    if count == 0 {
        return Slice { first: 0, last: 0 };
    }
    let window = (count as i64).min(limit);
    let centered = focus as i64 - limit / 2;
    let start = centered.clamp(0, count as i64 - window);
    Slice { first: start as usize, last: (start + window) as usize }
}

/// `InspectMethod.sequentialRange`.
fn sequential_range(count: usize, cursor: i32, limit: i64, request: &Request) -> Result<Slice, Failure> {
    if i64::from(cursor) > count as i64 {
        return Err(invalid_cursor(i64::from(cursor), request));
    }
    let end = (count as i64).min(i64::from(cursor) + limit) as usize;
    Ok(Slice { first: cursor as usize, last: end })
}
