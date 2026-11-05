//! `verify_method`, `verify_class`, `verify_diff`: dexscope's own conservative bytecode verifier.
//!
//! Ports `VerifyBytecode.kt` and the three dispatches with their `compactVerification` renderers. The
//! per-method pass lives in [`analysis`], the instruction decoder in [`decode`]. Classes are verified
//! one method at a time: only the small per-method results are kept, never the decoded instructions.
//!
//! `verify_diff` compares the two APKs' code items instruction by instruction in lockstep (without
//! materializing either instruction list) and keeps only the first `MAX_DIFF_METHODS` modified methods.

mod analysis;
pub(crate) mod decode;

use std::collections::HashMap;

use serde_json::{Value, json};

use self::analysis::{Abort, Deadline, MethodResult, Status, invalid_index, timeout_result, verify_method_body};
use self::decode::{Reader, Ref, Shape, VInsn, decode_one, internal, overflow, small_uint_failure};
use super::disasm::{MethodEntry, class_methods, split_method_arguments, utf16_cmp};
use super::opcodes::ReferenceKind;
use super::trace_arg::class_descriptor_argument;
use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, trim_trailing_newline};

const DEFAULT_TIMEOUT_MILLIS: i64 = 30_000;
const MAX_TIMEOUT_MILLIS: i64 = 120_000;
const MAX_DIFF_METHODS: usize = 10_000;
const MAX_CLASS_METHOD_RESULTS: usize = 256;

fn invalid(message: &str, recovery: &str) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, recovery)
}

fn timeout_millis(args: &Args) -> Result<i64, Failure> {
    Ok(args.optional_strict_int("timeout_millis")?.map_or(DEFAULT_TIMEOUT_MILLIS, i64::from))
}

fn validate_timeout(timeout: i64) -> Result<(), Failure> {
    if !(1..=MAX_TIMEOUT_MILLIS).contains(&timeout) {
        return Err(invalid(
            &format!("timeout_millis must be between 1 and {MAX_TIMEOUT_MILLIS}."),
            "Use a bounded positive timeout.",
        ));
    }
    Ok(())
}

/// `validateRequest`. The apk is already known non-blank.
fn validate_request(class: &str, method: Option<&str>, timeout: i64) -> Result<(), Failure> {
    if !class.starts_with('L') || !class.ends_with(';') {
        return Err(invalid("class_descriptor must be a class descriptor.", "Use Lcom/example/Class;."));
    }
    if let Some(method) = method
        && method.trim().is_empty()
    {
        return Err(invalid("method_signature must be non-empty.", "Provide a complete method signature."));
    }
    validate_timeout(timeout)
}

/// `timeoutFailure`.
fn timeout_failure(apk: &str, class: &str, method: Option<&str>, timeout: i64, stage: &str) -> Failure {
    Failure::new(
        "VERIFIER_TIMEOUT",
        format!("Verification exceeded its bounded timeout while {stage}."),
        "Use a larger bounded timeout or verify a narrower method request.",
    )
    .retryable(true)
    .diagnostics(json!({"apk": apk, "class": class, "method": method, "timeout_millis": timeout}))
}

/// `VerifyBytecode.resolveClass`.
fn resolve_class(loaded: &LoadedApk, descriptor: &str) -> Result<ClassRef, Failure> {
    match loaded.find_classes(descriptor) {
        [] => Err(Failure::new(
            "CLASS_NOT_FOUND",
            format!("Class '{descriptor}' was not found in the APK."),
            "Use an exact class descriptor from search-classes.",
        )),
        [class] => Ok(*class),
        _ => Err(Failure::new(
            "CLASS_AMBIGUOUS",
            format!("Class '{descriptor}' appears more than once in the APK."),
            "Use an APK with one class definition.",
        )),
    }
}

/// `VerifyBytecode.resolveMethod`.
fn resolve_method(
    dex: &reseam_dex::DexFile,
    class: ClassRef,
    descriptor: &str,
    signature: &str,
) -> Result<MethodEntry, Failure> {
    let full = signature.contains('(');
    let mut matches = Vec::new();
    for entry in class_methods(dex, class.index)? {
        let hit = if full { entry.signature(dex) == signature } else { entry.name(dex) == signature };
        if hit {
            matches.push(entry);
        }
    }
    match matches.len() {
        0 => Err(Failure::new(
            "METHOD_NOT_FOUND",
            format!("Method '{signature}' was not found in '{descriptor}'."),
            "Use an exact method signature from inspect-class.",
        )),
        1 => Ok(matches[0]),
        _ => Err(Failure::new(
            "METHOD_AMBIGUOUS",
            format!("Method '{signature}' is overloaded in '{descriptor}'."),
            "Use the complete name(parameters)return signature.",
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// verify_method / verify_class
// ---------------------------------------------------------------------------------------------

/// `verify_method`.
pub fn verify_method(ctx: &Ctx, args: &Args) -> CommandResult {
    let (class_descriptor, method_signature) = split_method_arguments(args, None, &["method_signature", "method"])?;
    let apk = args.required_string(&["apk"])?;
    let timeout = timeout_millis(args)?;
    validate_request(&class_descriptor, Some(&method_signature), timeout)?;
    let deadline = Deadline::new(timeout as u64);
    let loaded = ctx.repo.load(&apk)?;
    if let Err(stage) = deadline.check("loading APK") {
        return Err(timeout_failure(&apk, &class_descriptor, Some(&method_signature), timeout, &stage.0));
    }
    let class = resolve_class(&loaded, &class_descriptor)?;
    let dex = loaded.dex(class);
    let entry = resolve_method(dex, class, &class_descriptor, &method_signature)?;
    let result = match verify_method_body(&apk, dex, &class_descriptor, &entry, &deadline) {
        Ok(result) => result,
        Err(Abort::Timeout(stage)) => {
            return Err(timeout_failure(&apk, &class_descriptor, Some(&method_signature), timeout, &stage));
        }
        Err(Abort::Failure(failure)) => return Err(failure),
    };
    Ok(DispatchResult::new(method_structured(&result), compact_method(&result)))
}

struct ClassResult {
    apk: String,
    class: String,
    status: Status,
    methods: Vec<MethodResult>,
    skipped: usize,
}

/// `verify_class`.
pub fn verify_class(ctx: &Ctx, args: &Args) -> CommandResult {
    let class_descriptor = class_descriptor_argument(args)?;
    let apk = args.required_string(&["apk"])?;
    let timeout = timeout_millis(args)?;
    validate_request(&class_descriptor, None, timeout)?;
    let deadline = Deadline::new(timeout as u64);
    let loaded = ctx.repo.load(&apk)?;
    if let Err(stage) = deadline.check("loading APK") {
        return Err(timeout_failure(&apk, &class_descriptor, None, timeout, &stage.0));
    }
    let class = resolve_class(&loaded, &class_descriptor)?;
    let dex = loaded.dex(class);

    let mut ordered: Vec<(String, MethodEntry)> =
        class_methods(dex, class.index)?.into_iter().map(|entry| (entry.signature(dex), entry)).collect();
    ordered.sort_by(|left, right| utf16_cmp(&left.0, &right.0));

    let mut methods: Vec<MethodResult> = Vec::new();
    let mut skipped = 0usize;
    for (index, (signature, entry)) in ordered.iter().enumerate() {
        if index >= MAX_CLASS_METHOD_RESULTS {
            skipped += ordered.len() - index;
            break;
        }
        if let Err(stage) = deadline.check("resolving class methods") {
            methods.push(timeout_result(&apk, &class_descriptor, signature, &stage.0, 0, 0));
            break;
        }
        if !entry.has_bytecode() {
            skipped += 1;
            continue;
        }
        match verify_method_body(&apk, dex, &class_descriptor, entry, &deadline) {
            Ok(result) => methods.push(result),
            Err(Abort::Timeout(stage)) => {
                methods.push(timeout_result(&apk, &class_descriptor, signature, &stage, 0, 0));
                break;
            }
            Err(Abort::Failure(failure)) => return Err(failure),
        }
    }
    let status = if methods.iter().any(|method| method.status == Status::Invalid) {
        Status::Invalid
    } else if methods.iter().any(|method| method.status == Status::Inconclusive) || skipped > 0 {
        Status::Inconclusive
    } else {
        Status::Valid
    };
    if let Err(stage) = deadline.check("finalizing class verification") {
        return Err(timeout_failure(&apk, &class_descriptor, None, timeout, &stage.0));
    }
    let result = ClassResult { apk, class: class_descriptor, status, methods, skipped };
    Ok(DispatchResult::new(class_structured(&result), compact_class(&result)))
}

// ---------------------------------------------------------------------------------------------
// verify_diff
// ---------------------------------------------------------------------------------------------

/// `dispatchVerifyDiff`'s alias lookup: the first present, non-null value, which must be a string.
fn apk_alias(args: &Args, keys: &[&str], name: &str) -> Result<String, Failure> {
    for key in keys {
        match args.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(value)) => return Ok(value.clone()),
            Some(_) => break,
        }
    }
    Err(invalid(&format!("{name} must be provided."), "Provide source and target APKs."))
}

/// The pool values two references are compared by (`BaseXReference.equals`).
fn reference_key(dex: &reseam_dex::DexFile, reference: Ref) -> Result<String, Failure> {
    use reseam_dex::{FieldIdx, MethodIdx, StringIdx, TypeIdx};
    let index = reference.index as usize;
    Ok(match reference.kind {
        ReferenceKind::String if index < dex.strings().len() => dex.strings().get(StringIdx(reference.index)).into_owned(),
        ReferenceKind::Type if index < dex.types().len() => dex.type_descriptor(TypeIdx(reference.index)).into_owned(),
        ReferenceKind::Field if index < dex.fields().len() => dex.field_descriptor(FieldIdx(reference.index)),
        ReferenceKind::Method if index < dex.methods().len() => dex.method_descriptor(MethodIdx(reference.index)),
        ReferenceKind::String => return Err(invalid_index("string", reference.index, dex.strings().len())),
        ReferenceKind::Type => return Err(invalid_index("type", reference.index, dex.types().len())),
        ReferenceKind::Field => return Err(invalid_index("field", reference.index, dex.fields().len())),
        ReferenceKind::Method => return Err(invalid_index("method", reference.index, dex.methods().len())),
        ReferenceKind::MethodProto if index < dex.prototypes().len() => {
            dex.proto_descriptor(&dex.proto(reseam_dex::ProtoIdx(reference.index)))
        }
        ReferenceKind::MethodHandle if index < dex.method_handles().len() => {
            super::disasm::method_handle_text(dex, reseam_dex::MethodHandleIdx(reference.index)).map_err(|error| internal(&error))?
        }
        ReferenceKind::CallSite if index < dex.call_sites().len() => {
            super::disasm::call_site_text(dex, reseam_dex::CallSiteIdx(reference.index)).map_err(|error| internal(&error))?
        }
        ReferenceKind::MethodProto => return Err(invalid_index("method proto", reference.index, dex.prototypes().len())),
        ReferenceKind::MethodHandle => return Err(invalid_index("method handle", reference.index, dex.method_handles().len())),
        ReferenceKind::CallSite => return Err(invalid_index("call site", reference.index, dex.call_sites().len())),
        ReferenceKind::None => String::new(),
    })
}

fn target_reference_present(target: &VInsn) -> bool {
    target.reference.is_some() || target.bad_index_offset.is_some()
}

/// `instructionsEqual`.
fn instructions_equal(
    source_dex: &reseam_dex::DexFile,
    source: &VInsn,
    target_dex: &reseam_dex::DexFile,
    target: &VInsn,
) -> Result<bool, Failure> {
    if !std::ptr::eq(source.info, target.info) || source.units != target.units {
        return Ok(false);
    }
    let registers_equal = match (source.shape, target.shape) {
        (Shape::Five { count: a, regs: ra }, Shape::Five { count: b, regs: rb }) => {
            a == b && ra[..usize::from(a).min(5)] == rb[..usize::from(b).min(5)]
        }
        (left, right) => left == right,
    };
    if !registers_equal || source.literal != target.literal || source.branch != target.branch {
        return Ok(false);
    }
    if let Some(offset) = source.bad_index_offset.filter(|_| target_reference_present(target)) {
        return Err(small_uint_failure(offset));
    }
    if let Some(offset) = target.bad_index_offset.filter(|_| source.reference.is_some()) {
        return Err(small_uint_failure(offset));
    }
    match (source.reference, target.reference) {
        (Some(left), Some(right)) => {
            if left.kind != right.kind {
                return Ok(false);
            }
            if left.index == right.index && std::ptr::eq(source_dex, target_dex) {
                return Ok(true);
            }
            Ok(reference_key(source_dex, left)? == reference_key(target_dex, right)?)
        }
        _ => Ok(true),
    }
}

/// `isMethodModified`.
fn method_modified(
    source_dex: &reseam_dex::DexFile,
    source: &MethodEntry,
    target_dex: &reseam_dex::DexFile,
    target: &MethodEntry,
    method_name: &dyn Fn() -> String,
) -> Result<bool, Failure> {
    match (source.code_off != 0, target.code_off != 0) {
        (false, false) => return Ok(false),
        (false, true) | (true, false) => return Ok(true),
        _ => {}
    }
    let source_buf = source_dex.raw_buffer().ok_or_else(|| internal("the DEX has no backing buffer"))?;
    let target_buf = target_dex.raw_buffer().ok_or_else(|| internal("the DEX has no backing buffer"))?;
    let (source_reader, target_reader) = (Reader { buf: source_buf }, Reader { buf: target_buf });
    let (source_off, target_off) = (source.code_off as usize, target.code_off as usize);
    if source_reader.u16(source_off)? != target_reader.u16(target_off)? {
        return Ok(true);
    }
    let source_end = code_end(&source_reader, source_off)?;
    let target_end = code_end(&target_reader, target_off)?;
    let (mut source_pos, mut target_pos) = (source_off + 16, target_off + 16);
    loop {
        match (source_pos < source_end, target_pos < target_end) {
            (false, false) => return Ok(false),
            (true, false) | (false, true) => return Ok(true),
            _ => {}
        }
        let left = decode_one(&source_reader, source_pos)?;
        walk_check(&left, source_pos, source_end, method_name)?;
        let right = decode_one(&target_reader, target_pos)?;
        walk_check(&right, target_pos, target_end, method_name)?;
        if !instructions_equal(source_dex, &left, target_dex, &right)? {
            return Ok(true);
        }
        if left.units <= 0 || right.units <= 0 {
            return Err(internal("instruction width is not positive; the instruction stream cannot advance"));
        }
        source_pos += left.units as usize * 2;
        target_pos += right.units as usize * 2;
    }
}

/// The exceptions dexlib2 throws while listing a method's instructions; `isMethodModified` does not catch them.
fn walk_check(insn: &VInsn, position: usize, end: usize, method_name: &dyn Fn() -> String) -> Result<(), Failure> {
    let internal = |message: &str| {
        let message: String = message.chars().take(500).collect();
        Failure::new(
            "INTERNAL_ERROR",
            format!("Request failed unexpectedly: {message}"),
            "Retry the request; if it persists, inspect the daemon log.",
        )
        .status(500)
    };
    if let Some(error) = insn.walk_error {
        return Err(internal(&error.message()));
    }
    let after = usize::try_from(insn.units).ok().and_then(|units| position.checked_add(units * 2));
    if after.is_none_or(|after| after > end) {
        return Err(internal(&format!("The last instruction in method {} is truncated", method_name())));
    }
    Ok(())
}

fn code_end(reader: &Reader<'_>, code_off: usize) -> Result<usize, Failure> {
    let size = reader.u32(code_off + 12)? as usize;
    size.checked_mul(2).and_then(|bytes| (code_off + 16).checked_add(bytes)).ok_or_else(overflow)
}

struct DiffResult {
    source_apk: String,
    target_apk: String,
    status: Status,
    modified: usize,
    invalid: usize,
    inconclusive: usize,
    valid: usize,
    invalid_methods: Vec<MethodResult>,
    sample: Vec<MethodResult>,
}

/// `hasVerifiableImplementation`.
fn verifiable(entry: &MethodEntry) -> bool {
    entry.has_bytecode()
}

/// `verify_diff`.
pub fn verify_diff(ctx: &Ctx, args: &Args) -> CommandResult {
    let source = apk_alias(args, &["source_apk", "sourceApk", "apk1", "original_apk"], "source_apk")?;
    let target = apk_alias(args, &["target_apk", "targetApk", "apk2", "patched_apk", "apk"], "target_apk")?;
    let source_apk = crate::server::apk::normalize(&source)?;
    let target_apk = crate::server::apk::normalize(&target)?;
    let timeout = timeout_millis(args)?;
    if source_apk.trim().is_empty() {
        return Err(invalid("source_apk must be non-empty.", "Provide an existing source APK path."));
    }
    if target_apk.trim().is_empty() {
        return Err(invalid("target_apk must be non-empty.", "Provide an existing target APK path."));
    }
    validate_timeout(timeout)?;
    let deadline = Deadline::new(timeout as u64);
    let source_loaded = ctx.repo.load(&source_apk)?;
    let target_loaded = ctx.repo.load(&target_apk)?;
    let timed_out = |stage: &str| timeout_failure(&target_apk, "<diff>", None, timeout, stage);
    if let Err(stage) = deadline.check("comparing classes across APKs") {
        return Err(timed_out(&stage.0));
    }

    // Modified methods: only the first MAX_DIFF_METHODS are kept, the rest are counted.
    let mut modified: Vec<(ClassRef, MethodEntry)> = Vec::new();
    let mut modified_count = 0usize;
    for target_class in target_loaded.classes() {
        if let Err(stage) = deadline.check_every(modified_count, "scanning target classes") {
            return Err(timed_out(&stage.0));
        }
        let target_dex = target_loaded.dex(target_class);
        let descriptor = target_loaded.descriptor(target_class);
        let source_class = source_loaded.find_classes(&descriptor).last().copied();
        let target_methods = class_methods(target_dex, target_class.index)?;
        let mut note = |entry: MethodEntry| {
            if modified.len() < MAX_DIFF_METHODS {
                modified.push((target_class, entry));
            }
            modified_count += 1;
        };
        match source_class {
            None => {
                for entry in target_methods {
                    if verifiable(&entry) {
                        note(entry);
                    }
                }
            }
            Some(source_class) => {
                let source_dex = source_loaded.dex(source_class);
                let mut source_methods: HashMap<String, MethodEntry> = HashMap::new();
                for entry in class_methods(source_dex, source_class.index)? {
                    source_methods.insert(entry.signature(source_dex), entry);
                }
                for entry in target_methods {
                    if !verifiable(&entry) {
                        continue;
                    }
                    let signature = entry.signature(target_dex);
                    match source_methods.get(&signature) {
                        None => note(entry),
                        Some(source_entry) => {
                            let name = || format!("{descriptor}->{signature}");
                            if method_modified(source_dex, source_entry, target_dex, &entry, &name)? {
                                note(entry);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut results: Vec<MethodResult> = Vec::new();
    for (class, entry) in &modified {
        let dex = target_loaded.dex(*class);
        let descriptor = target_loaded.descriptor(*class);
        if let Err(stage) = deadline.check("verifying modified method") {
            results.push(timeout_result(&target_apk, &descriptor, &entry.signature(dex), &stage.0, 0, 0));
            break;
        }
        match verify_method_body(&target_apk, dex, &descriptor, entry, &deadline) {
            Ok(result) => results.push(result),
            Err(Abort::Timeout(stage)) => {
                results.push(timeout_result(&target_apk, &descriptor, &entry.signature(dex), &stage, 0, 0));
                break;
            }
            Err(Abort::Failure(failure)) => return Err(failure),
        }
    }

    let invalid_count = results.iter().filter(|result| result.status == Status::Invalid).count();
    let inconclusive_count = results.iter().filter(|result| result.status == Status::Inconclusive).count();
    let valid_count = results.iter().filter(|result| result.status == Status::Valid).count();
    let status = if invalid_count > 0 {
        Status::Invalid
    } else if inconclusive_count > 0 {
        Status::Inconclusive
    } else {
        Status::Valid
    };
    let invalid_methods: Vec<MethodResult> =
        results.iter().filter(|result| result.status == Status::Invalid).cloned().collect();
    let sample: Vec<MethodResult> = results.iter().take(64).cloned().collect();
    let result = DiffResult {
        source_apk,
        target_apk,
        status,
        modified: modified_count,
        invalid: invalid_count,
        inconclusive: inconclusive_count,
        valid: valid_count,
        invalid_methods,
        sample,
    };
    Ok(DispatchResult::new(diff_structured(&result), compact_diff(&result)))
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

fn method_structured(result: &MethodResult) -> Value {
    let diagnostics: Vec<Value> = result
        .diagnostics
        .iter()
        .map(|diagnostic| {
            json!({
                "code": diagnostic.code,
                "severity": diagnostic.severity,
                "instruction_index": diagnostic.instruction_index,
                "code_offset": diagnostic.code_offset,
                "register": diagnostic.register,
                "message": diagnostic.message,
            })
        })
        .collect();
    json!({
        "apk": result.apk,
        "class": result.class,
        "method": result.signature,
        "status": result.status.name(),
        "valid": result.valid,
        "instruction_count": result.instruction_count,
        "register_count": result.register_count,
        "diagnostics": diagnostics,
        "checks": {
            "instruction_widths": result.checks[0],
            "register_bounds": result.checks[1],
            "branch_targets": result.checks[2],
            "reference_indices": result.checks[3],
            "register_type_flow": result.checks[4],
        },
    })
}

fn class_structured(result: &ClassResult) -> Value {
    let count = |status: Status| result.methods.iter().filter(|method| method.status == status).count();
    json!({
        "apk": result.apk,
        "class": result.class,
        "status": result.status.name(),
        "valid": result.status == Status::Valid,
        "method_count": result.methods.len(),
        "skipped_methods": result.skipped,
        "invalid_methods": count(Status::Invalid),
        "inconclusive_methods": count(Status::Inconclusive),
        "methods": result.methods.iter().map(method_structured).collect::<Vec<_>>(),
    })
}

fn diff_structured(result: &DiffResult) -> Value {
    json!({
        "source_apk": result.source_apk,
        "target_apk": result.target_apk,
        "status": result.status.name(),
        "valid": result.status == Status::Valid,
        "modified_methods_count": result.modified,
        "invalid_methods_count": result.invalid,
        "inconclusive_methods_count": result.inconclusive,
        "valid_methods_count": result.valid,
        "invalid_methods": result.invalid_methods.iter().take(64).map(method_structured).collect::<Vec<_>>(),
        "sample_methods": result.sample.iter().take(64).map(method_structured).collect::<Vec<_>>(),
    })
}

/// ` @ offset 0x..` for a diagnostic that has a code offset.
fn offset_suffix(offset: Option<i32>) -> String {
    offset.map_or_else(String::new, |offset| format!(" @ offset 0x{offset:x}"))
}

/// `compactVerification(MethodResult)`.
fn compact_method(result: &MethodResult) -> String {
    let mut out = format!("{}->{}: {}", result.class, result.signature, result.status.name());
    if !result.diagnostics.is_empty() {
        out.push('\n');
        for issue in &result.diagnostics {
            out.push_str(&format!("  {}: {}{}\n", issue.severity, issue.message, offset_suffix(issue.code_offset)));
        }
    }
    trim_trailing_newline(out)
}

/// `compactVerification(ClassResult)`.
fn compact_class(result: &ClassResult) -> String {
    let mut out = format!("{}: {} methods={}", result.class, result.status.name(), result.methods.len());
    for method in &result.methods {
        out.push_str(&format!("\n  {}: {}", method.signature, method.status.name()));
        let diagnostic = method
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == "error")
            .or_else(|| method.diagnostics.first());
        if let Some(diagnostic) = diagnostic {
            out.push_str(&format!(" \u{2014} {}: {}", diagnostic.code, diagnostic.message));
        }
    }
    if result.skipped > 0 {
        out.push_str(&format!("\n  skipped={}", result.skipped));
    }
    trim_trailing_newline(out)
}

/// `compactVerification(DiffResult)`.
fn compact_diff(result: &DiffResult) -> String {
    let mut out = String::new();
    if result.status == Status::Invalid {
        out.push_str(&format!(
            "FAILED: {} invalid method(s) found across {} -> {} ({} modified methods: {} invalid, {} inconclusive, {} valid):\n",
            result.invalid, result.source_apk, result.target_apk, result.modified, result.invalid, result.inconclusive, result.valid
        ));
        for method in result.invalid_methods.iter().take(32) {
            out.push_str(&format!("  {}->{}: {}\n", method.class, method.signature, method.status.name()));
            for diagnostic in method.diagnostics.iter().take(5) {
                out.push_str(&format!(
                    "    {}: {}{}\n",
                    diagnostic.severity,
                    diagnostic.message,
                    offset_suffix(diagnostic.code_offset)
                ));
            }
        }
        if result.invalid_methods.len() > 32 {
            out.push_str(&format!("  ... and {} more invalid method(s)\n", result.invalid_methods.len() - 32));
        }
    } else {
        out.push_str(&format!(
            "Verified {} modified method(s) across {} -> {}: {} ({} valid, {} inconclusive, 0 invalid)",
            result.modified,
            result.source_apk,
            result.target_apk,
            result.status.name(),
            result.valid,
            result.inconclusive
        ));
        if result.inconclusive > 0 && result.sample.iter().any(|method| method.status == Status::Inconclusive) {
            out.push('\n');
            for method in result.sample.iter().filter(|method| method.status == Status::Inconclusive).take(10) {
                out.push_str(&format!("  {}->{}: INCONCLUSIVE", method.class, method.signature));
                if let Some(diagnostic) = method.diagnostics.first() {
                    out.push_str(&format!(" \u{2014} {}: {}", diagnostic.code, diagnostic.message));
                }
                out.push('\n');
            }
            if result.inconclusive > 10 {
                out.push_str(&format!("  ... and {} more inconclusive methods\n", result.inconclusive - 10));
            }
        }
    }
    trim_trailing_newline(out)
}
