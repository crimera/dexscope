//! `find_references` (`xref`): the incoming callers, readers, and writers of a method, field, or type,
//! or the outgoing references of a method or class.
//!
//! Ports `FindReferences.kt` along its in-memory path, which the JVM follows while no complete
//! persistent index exists, and `dispatchFindReferences` from `DaemonServer.kt`. Incoming hits come from
//! reseam's per-DEX ref index (method and field targets) or a full instruction scan (type targets).
//! Outgoing hits come from scanning the target class's own methods. Opcode names, reference kinds, and
//! widths follow `opcodes.rs`, the `Opcodes.getDefault()` (API 20) table, not reseam's catalogue.
//!
//! The `kind=string` branch answers with search_anchors' STRING search (`anchors::search_page`).
//! Forwarded to the JVM daemon: any APK whose bytecode holds an opcode the API-20 table decodes
//! differently from reseam (0xe3-0xff, or an undecodable byte).

use std::collections::BTreeMap;

use reseam_dex::DebugBytecode;
use reseam_dex::{
    CodeItem, DexError, DexFile, FieldIdx, Instruction, MethodIdx, MethodKind, RefKey, RefQuery, TypeIdx,
};
use serde_json::{Value, json};

use super::anchor_index::Kind as AnchorKind;
use super::anchors;
use super::cfg;
use super::opcodes::{self, OpcodeInfo, ReferenceKind as Pool};
use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, compact_no_matches, safe_message};

mod callers;

const DEFAULT_OFFSET: i32 = 0;
const DEFAULT_LIMIT: i32 = 25;
const MAX_LIMIT: i32 = 500;
const MAX_OPCODE_FILTERS: usize = 32;
const MAX_OPCODE_FILTER_LENGTH: usize = 64;
const MAX_PACKAGE_FILTER_LENGTH: usize = 512;
const MAX_DESCRIPTOR_LENGTH: usize = 4096;
const MAX_DIAGNOSTIC_NOTES: usize = 8;
const OPCODE_FAMILIES: [&str; 7] = ["INVOKE", "IGET", "IPUT", "SGET", "SPUT", "FIELD_READ", "FIELD_WRITE"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Direction {
    Incoming,
    Outgoing,
}

impl Direction {
    fn wire(self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Auto,
    Method,
    Field,
    Type,
    All,
}

impl Kind {
    fn wire(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Method => "method",
            Self::Field => "field",
            Self::Type => "type",
            Self::All => "all",
        }
    }

    /// The reference kind a request names outright. `auto` and `all` name none.
    fn concrete(self) -> Option<RefKind> {
        match self {
            Self::Method => Some(RefKind::Method),
            Self::Field => Some(RefKind::Field),
            Self::Type => Some(RefKind::Type),
            Self::Auto | Self::All => None,
        }
    }
}

/// `ReferenceKind` of a resolved target: what the descriptor names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RefKind {
    Method,
    Field,
    Type,
}

impl RefKind {
    fn wire(self) -> &'static str {
        match self {
            Self::Method => "method",
            Self::Field => "field",
            Self::Type => "type",
        }
    }
}

/// A pool member a reference points at, within one DEX file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RefId {
    Method(MethodIdx),
    Field(FieldIdx),
    Type(TypeIdx),
}

struct Request {
    apk: String,
    target: String,
    direction: Direction,
    kind: Kind,
    opcode_filter: Vec<String>,
    package_filter: Option<String>,
    offset: i64,
    limit: i64,
}

/// A parsed target descriptor, as `TargetDescriptorParser` produces it.
#[derive(Clone, Debug)]
struct Descriptor {
    kind: RefKind,
    defining_class: String,
    name: Option<String>,
    /// Method targets: `(params)return`. Field targets: the field's type descriptor.
    signature: Option<String>,
    descriptor: String,
    is_defined_in_apk: bool,
}

/// `xref` / `find_references`. Reads and validates the arguments in the order `dispatchFindReferences` and
/// `FindReferences.find` do, then answers from the in-memory path.
pub fn find_references(ctx: &Ctx, args: &Args) -> CommandResult {
    if args.optional_string(&["kind"])?.is_some_and(|kind| kind.eq_ignore_ascii_case("string")) {
        if args.int("depth", 1)? > 1 {
            return Err(Failure::invalid_argument("--depth is not available with --kind string."));
        }
        return string_lookup(ctx, args);
    }
    let mut request = parse_request(args)?;
    let depth = parse_depth(args, &request)?;
    if depth >= 2 {
        // The tree has its own default limit; an explicit `limit` is still clamped by `validate`.
        request.limit = i64::from(args.optional_int("limit")?.unwrap_or(callers::DEFAULT_LIMIT));
    }
    validate(&mut request)?;
    let table = args.boolean("table", false)?;

    // The indexed-scope check parses an incoming, non-`all` target before the APK is opened.
    let early = (request.direction == Direction::Incoming && request.kind != Kind::All)
        .then(|| parse_descriptor(&request.target, request.kind))
        .transpose()?;
    let loaded = ctx.repo.load(&request.apk)?;
    let parsed = match early {
        Some(parsed) => parsed,
        None => parse_descriptor(&request.target, request.kind)?,
    };
    let resolution = resolve(&loaded, parsed, request.direction, &request.apk)?;
    if depth >= 2 {
        if resolution.target.kind == RefKind::Type || resolution.target.signature.is_none() {
            return Err(Failure::invalid_argument(
                "--depth needs a full method descriptor (Lcls;->name(params)ret) or a field descriptor target.",
            ));
        }
        return callers::callers_tree(&loaded, &resolution.target, depth as usize, request.limit as usize);
    }
    let filter = OpcodeFilter::parse(&request.opcode_filter)?;
    let window = match request.direction {
        Direction::Incoming => incoming_page(&loaded, &resolution.target, &request, &filter)?,
        Direction::Outgoing => outgoing_page(&loaded, &resolution, &request, &filter)?,
    };
    respond(&request, &resolution.target, window, table)
}

/// The `depth` argument: 1 keeps the one-level listing; 2..=6 asks for a caller tree.
fn parse_depth(args: &Args, request: &Request) -> Result<i32, Failure> {
    let depth = args.int("depth", 1)?;
    if !(1..=callers::MAX_DEPTH).contains(&depth) {
        return Err(Failure::invalid_argument(format!("depth must be between 1 and {}.", callers::MAX_DEPTH)));
    }
    if depth >= 2 {
        if request.direction == Direction::Outgoing {
            return Err(Failure::new(
                "INVALID_ARGUMENT",
                "--depth greater than 1 is only available with --direction in (callers).",
                "Drop --depth, or use --direction in.",
            ));
        }
        if matches!(request.kind, Kind::Type | Kind::All) {
            return Err(Failure::invalid_argument("--depth needs a method or field target (--kind method|field)."));
        }
    }
    Ok(depth)
}

/// The `kind=string` branch of `dispatchFindReferences`: search_anchors' STRING search, with the target as
/// the anchor and `offset` as the cursor. The arguments are read in the order the Kotlin call reads them.
fn string_lookup(ctx: &Ctx, args: &Args) -> CommandResult {
    let direction = args
        .optional_string(&["direction"])?
        .map_or_else(|| "incoming".to_string(), |value| value.to_lowercase());
    if direction != "incoming" {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "String xrefs support incoming lookup only.",
            "Use search_anchors with kind string, or xref with a method, field, type, or all target.",
        ));
    }
    let apk = args.required_string(&["apk"])?;
    let target = args.required_string(&["target"])?;
    let package_filter = args.optional_string(&["package_filter"])?;
    let limit = args.int("limit", anchors::DEFAULT_LIMIT)?;
    let offset = args.int("offset", DEFAULT_OFFSET)?;
    let (matches, next_cursor) =
        anchors::search_page(ctx, &apk, AnchorKind::String, &target, package_filter.as_deref(), limit, offset)?;
    let table = args.boolean("table", false)?;
    Ok(anchors::render(&matches, next_cursor, table))
}

fn parse_request(args: &Args) -> Result<Request, Failure> {
    let apk = args.required_string(&["apk"])?;
    let target = args.required_string(&["target"])?;
    let direction = parse_enum(
        args.optional_string(&["direction"])?,
        &[("incoming", Direction::Incoming), ("outgoing", Direction::Outgoing)],
        Direction::Incoming,
        "Direction",
    )?;
    let kind = parse_enum(
        args.optional_string(&["kind"])?,
        &[
            ("auto", Kind::Auto),
            ("method", Kind::Method),
            ("field", Kind::Field),
            ("type", Kind::Type),
            ("all", Kind::All),
        ],
        Kind::Auto,
        "Kind",
    )?;
    let opcode_filter = args.string_list("opcode_filter")?;
    let package_filter = args.optional_string(&["package_filter"])?;
    let offset = args.int("offset", DEFAULT_OFFSET)?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    Ok(Request {
        apk,
        target,
        direction,
        kind,
        opcode_filter,
        package_filter,
        offset: i64::from(offset),
        limit: i64::from(limit),
    })
}

/// `DaemonServer.parseEnum`: lowercase, `-` as `_`, matched against the constant names.
fn parse_enum<T: Copy>(value: Option<String>, choices: &[(&str, T)], default: T, type_name: &str) -> Result<T, Failure> {
    let Some(value) = value else { return Ok(default) };
    let normalized = value.to_lowercase().replace('-', "_");
    if let Some((_, choice)) = choices.iter().find(|(name, _)| *name == normalized) {
        return Ok(*choice);
    }
    let names: Vec<&str> = choices.iter().map(|(name, _)| *name).collect();
    Err(Failure::new(
        "INVALID_ARGUMENT",
        format!("Invalid {type_name} value '{value}'."),
        format!("Use one of: {}.", names.join(", ")),
    ))
}

/// `FindReferences.validateRequest`: bounds checks, and the clamp of `limit` to the maximum.
fn validate(request: &mut Request) -> Result<(), Failure> {
    if request.offset < 0 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "offset must be non-negative.",
            "Use a zero-based non-negative pagination offset.",
        ));
    }
    if request.limit < 1 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            format!("Use a bounded page size between 1 and {MAX_LIMIT}."),
        ));
    }
    if let Some(package) = &request.package_filter
        && (package.is_empty()
            || utf16_len(package) > MAX_PACKAGE_FILTER_LENGTH
            || package.chars().any(java_is_whitespace))
    {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "package_filter must be a non-empty internal package prefix without whitespace.",
            "Use a prefix such as com/x/composer/ or omit package_filter.",
        ));
    }
    if request.opcode_filter.len() > MAX_OPCODE_FILTERS {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("opcode_filter may contain at most {MAX_OPCODE_FILTERS} values."),
            "Use a smaller bounded set of opcode names or families.",
        ));
    }
    request.limit = request.limit.min(i64::from(MAX_LIMIT));
    Ok(())
}

/// `TargetDescriptorParser.parse`: the descriptor grammar of dexlib2 (method, field, type, and the
/// method-name prefix form). `is_defined_in_apk` is set later, once the APK is open.
fn parse_descriptor(target: &str, requested: Kind) -> Result<Descriptor, Failure> {
    if target.is_empty() || utf16_len(target) > MAX_DESCRIPTOR_LENGTH {
        return Err(invalid_descriptor(
            target,
            &format!("Target descriptor must be non-empty and no longer than {MAX_DESCRIPTOR_LENGTH} characters."),
        ));
    }
    let parsed = parse_syntax(target)?;
    if let Some(expected) = requested.concrete()
        && expected != parsed.kind
    {
        return Err(invalid_descriptor(
            target,
            &format!(
                "Target descriptor is {}, but kind '{}' was requested.",
                parsed.kind.wire(),
                requested.wire()
            ),
        ));
    }
    Ok(parsed)
}

fn parse_syntax(target: &str) -> Result<Descriptor, Failure> {
    if target.starts_with('[') {
        if !is_valid_type(target, false) {
            return Err(invalid_descriptor(target, "Malformed array type descriptor."));
        }
        return Ok(type_descriptor(target));
    }
    if is_valid_class(target) {
        return Ok(type_descriptor(target));
    }
    let delimiter = target
        .find("->")
        .filter(|&index| index > 0)
        .ok_or_else(|| invalid_descriptor(target, "Missing or repeated '->' member delimiter."))?;
    if target[delimiter + 2..].contains("->") {
        return Err(invalid_descriptor(target, "Missing or repeated '->' member delimiter."));
    }
    let defining = &target[..delimiter];
    if !is_valid_class(defining) {
        return Err(invalid_descriptor(target, "The defining class is not a valid class descriptor."));
    }
    let member = &target[delimiter + 2..];
    if let Some(open) = member.find('(') {
        return parse_method(target, defining, member, open);
    }
    if member.contains(':') {
        return parse_field(target, defining, member);
    }
    if !is_valid_member_name(member) {
        return Err(invalid_descriptor(target, "Method prefix must be a valid member name."));
    }
    Ok(Descriptor {
        kind: RefKind::Method,
        defining_class: defining.to_string(),
        name: Some(member.to_string()),
        signature: None,
        descriptor: format!("{defining}->{member}"),
        is_defined_in_apk: false,
    })
}

fn parse_method(target: &str, defining: &str, member: &str, open: usize) -> Result<Descriptor, Failure> {
    let malformed = || {
        invalid_descriptor(
            target,
            "Malformed method descriptor; expected name(parameter-descriptors)return-descriptor.",
        )
    };
    let Some(close) = member[open + 1..].find(')').map(|index| open + 1 + index) else {
        return Err(malformed());
    };
    let name = &member[..open];
    if open == 0
        || member.rfind(')') != Some(close)
        || close + 1 == member.len()
        || member[open + 1..].contains('(')
        || !is_valid_member_name(name)
    {
        return Err(malformed());
    }
    let parameters = &member[open + 1..close];
    if !is_valid_parameters(parameters) {
        return Err(invalid_descriptor(target, "Method parameter descriptors are not valid Dalvik types."));
    }
    let return_type = &member[close + 1..];
    if !is_valid_type(return_type, true) {
        return Err(invalid_descriptor(target, "Method return descriptor is not a valid Dalvik type."));
    }
    Ok(Descriptor {
        kind: RefKind::Method,
        defining_class: defining.to_string(),
        name: Some(name.to_string()),
        signature: Some(format!("({parameters}){return_type}")),
        descriptor: format!("{defining}->{name}({parameters}){return_type}"),
        is_defined_in_apk: false,
    })
}

fn parse_field(target: &str, defining: &str, member: &str) -> Result<Descriptor, Failure> {
    let colon = member.find(':').unwrap_or(0);
    if colon == 0 || member.rfind(':') != Some(colon) || !is_valid_member_name(&member[..colon]) {
        return Err(invalid_descriptor(target, "Malformed field descriptor; expected name:field-type."));
    }
    let name = &member[..colon];
    let field_type = &member[colon + 1..];
    if !is_valid_type(field_type, false) {
        return Err(invalid_descriptor(target, "Field type is not a valid Dalvik type descriptor."));
    }
    Ok(Descriptor {
        kind: RefKind::Field,
        defining_class: defining.to_string(),
        name: Some(name.to_string()),
        signature: Some(field_type.to_string()),
        descriptor: format!("{defining}->{name}:{field_type}"),
        is_defined_in_apk: false,
    })
}

fn type_descriptor(descriptor: &str) -> Descriptor {
    Descriptor {
        kind: RefKind::Type,
        defining_class: descriptor.to_string(),
        name: None,
        signature: None,
        descriptor: descriptor.to_string(),
        is_defined_in_apk: false,
    }
}

fn invalid_descriptor(target: &str, detail: &str) -> Failure {
    Failure::new(
        "INVALID_DESCRIPTOR",
        format!("Malformed target descriptor '{target}': {detail}"),
        "Use a canonical method (Lpkg/Class;->name(params)return), field (Lpkg/Class;->name:type), or type descriptor.",
    )
}

fn is_letter_or_digit(c: char) -> bool {
    // Approximates Java's `Character.isLetterOrDigit`; the two differ only for some non-ASCII categories.
    c.is_alphanumeric()
}

fn is_valid_member_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| is_letter_or_digit(c) || matches!(c, '_' | '$' | '<' | '>' | '-'))
}

fn is_valid_class_body(body: &str) -> bool {
    !body.is_empty()
        && body.split('/').all(|segment| {
            !segment.is_empty() && segment.chars().all(|c| is_letter_or_digit(c) || c == '_' || c == '$')
        })
}

fn is_valid_class(value: &str) -> bool {
    value.starts_with('L') && value.ends_with(';') && value.len() > 2 && is_valid_class_body(&value[1..value.len() - 1])
}

fn is_valid_parameters(value: &str) -> bool {
    let mut position = 0;
    while position < value.len() {
        match descriptor_end(value, position, false) {
            Some(next) => position = next,
            None => return false,
        }
    }
    true
}

fn is_valid_type(value: &str, allow_void: bool) -> bool {
    descriptor_end(value, 0, allow_void) == Some(value.len())
}

/// The byte index just past the descriptor that starts at `start`, if one does.
fn descriptor_end(value: &str, start: usize, allow_void: bool) -> Option<usize> {
    if start >= value.len() {
        return None;
    }
    let bytes = value.as_bytes();
    let mut position = start;
    while position < bytes.len() && bytes[position] == b'[' {
        position += 1;
    }
    if position >= bytes.len() {
        return None;
    }
    match bytes[position] {
        b'V' => (allow_void && position == start).then_some(position + 1),
        b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => Some(position + 1),
        b'L' => {
            let semicolon = value[position + 1..].find(';')? + position + 1;
            if semicolon == position + 1 || !is_valid_class_body(&value[position + 1..semicolon]) {
                return None;
            }
            Some(semicolon + 1)
        }
        _ => None,
    }
}

/// Resolves a target in the APK's class namespace, as `FindReferences.resolveTarget` does.
struct Resolution {
    target: Descriptor,
    class: Option<ClassRef>,
    /// The method a `(params)return` target names, within `class`'s DEX file.
    method: Option<MethodIdx>,
}

fn resolve(loaded: &LoadedApk, mut target: Descriptor, direction: Direction, apk: &str) -> Result<Resolution, Failure> {
    let classes = loaded.find_classes(&target.defining_class);
    if target.kind == RefKind::Type {
        if direction == Direction::Outgoing && classes.len() > 1 {
            return Err(Failure::new(
                "TARGET_AMBIGUOUS",
                format!("Type '{}' appears in multiple DEX class definitions.", target.defining_class),
                "Use an APK with one definition for the requested outgoing class target.",
            ));
        }
        target.is_defined_in_apk = !classes.is_empty();
        let class = (classes.len() == 1).then(|| classes[0]);
        return Ok(Resolution { target, class, method: None });
    }
    if classes.is_empty() {
        return Ok(Resolution { target, class: None, method: None });
    }
    if classes.len() > 1 {
        return Err(Failure::new(
            "TARGET_AMBIGUOUS",
            format!("Class '{}' appears in multiple DEX class definitions.", target.defining_class),
            "Use an APK with one definition for the requested target.",
        ));
    }
    let class = classes[0];
    target.is_defined_in_apk = true;
    let dex = loaded.dex(class);
    let method = match (target.kind, target.signature.as_deref()) {
        (RefKind::Method, Some(signature)) => {
            let name = target.name.as_deref().unwrap_or_default();
            let matches: Vec<MethodIdx> = class_methods(dex, class.index)
                .map_err(|error| scan_failed(apk, &error))?
                .into_iter()
                .map(|slot| slot.method)
                .filter(|&method| {
                    let id = dex.method_id(method);
                    dex.strings().get(id.name) == name && dex.proto_descriptor(&dex.proto(id.proto)) == signature
                })
                .collect();
            Some(single(matches, &target, apk)?)
        }
        (RefKind::Field, Some(field_type)) => {
            let name = target.name.as_deref().unwrap_or_default();
            let matches: Vec<FieldIdx> = class_fields(dex, class.index)
                .map_err(|error| scan_failed(apk, &error))?
                .into_iter()
                .filter(|&field| {
                    let id = dex.field_id(field);
                    dex.strings().get(id.name) == name && dex.type_descriptor(id.type_) == field_type
                })
                .collect();
            single(matches, &target, apk)?;
            None
        }
        _ => None,
    };
    Ok(Resolution { target, class: Some(class), method })
}

fn single<T>(mut matches: Vec<T>, target: &Descriptor, apk: &str) -> Result<T, Failure> {
    match matches.len() {
        0 => Err(target_not_found(target, apk)),
        1 => Ok(matches.swap_remove(0)),
        _ => Err(Failure::new(
            "TARGET_AMBIGUOUS",
            format!("Multiple {} definitions matched '{}' in APK '{apk}'.", target.kind.wire(), target.descriptor),
            "Use an APK with unique class/member definitions.",
        )),
    }
}

/// `targetNotFound`: the member or type the descriptor names is absent from the APK.
fn target_not_found(target: &Descriptor, apk: &str) -> Failure {
    let capitalized = match target.kind {
        RefKind::Method => "Method",
        RefKind::Field => "Field",
        RefKind::Type => "Type",
    };
    Failure::new(
        "TARGET_NOT_FOUND",
        format!("{capitalized} '{}' was not found in APK '{apk}'.", target.descriptor),
        "Verify the exact target signature with search_anchors or inspect_method.",
    )
}

/// One instruction-bearing method of a class, in dexlib2's order: direct methods, then virtual methods.
#[derive(Clone, Copy)]
struct MethodSlot {
    method: MethodIdx,
    kind: MethodKind,
    position: usize,
}

fn class_methods(dex: &DexFile, class_idx: usize) -> reseam_dex::Result<Vec<MethodSlot>> {
    let mut slots = Vec::new();
    if let Some(class) = dex.classes().resident(class_idx) {
        if let Some(data) = class.class_data.as_deref() {
            push_slots(&mut slots, data.direct_methods.iter().map(|m| m.method), MethodKind::Direct);
            push_slots(&mut slots, data.virtual_methods.iter().map(|m| m.method), MethodKind::Virtual);
        }
        return Ok(slots);
    }
    let Some(skeleton) = dex.class_skeleton(class_idx)? else {
        return Ok(slots);
    };
    push_slots(&mut slots, skeleton.direct_methods.iter().map(|h| h.method), MethodKind::Direct);
    push_slots(&mut slots, skeleton.virtual_methods.iter().map(|h| h.method), MethodKind::Virtual);
    Ok(slots)
}

fn push_slots(slots: &mut Vec<MethodSlot>, methods: impl Iterator<Item = MethodIdx>, kind: MethodKind) {
    slots.extend(methods.enumerate().map(|(position, method)| MethodSlot { method, kind, position }));
}

/// A class's declared fields: static then instance, as dexlib2 lists them.
fn class_fields(dex: &DexFile, class_idx: usize) -> reseam_dex::Result<Vec<FieldIdx>> {
    if let Some(class) = dex.classes().resident(class_idx) {
        return Ok(class.class_data.as_deref().map_or_else(Vec::new, |data| {
            data.static_fields.iter().chain(&data.instance_fields).map(|f| f.field).collect()
        }));
    }
    let Some(skeleton) = dex.class_skeleton(class_idx)? else {
        return Ok(Vec::new());
    };
    Ok(skeleton.static_fields.iter().chain(&skeleton.instance_fields).map(|f| f.field).collect())
}

fn method_signature(dex: &DexFile, method: MethodIdx) -> String {
    let id = dex.method_id(method);
    format!("{}{}", dex.strings().get(id.name), dex.proto_descriptor(&dex.proto(id.proto)))
}

fn method_symbol(dex: &DexFile, method: MethodIdx) -> String {
    let id = dex.method_id(method);
    format!(
        "{}->{}{}",
        dex.type_descriptor(id.class),
        dex.strings().get(id.name),
        dex.proto_descriptor(&dex.proto(id.proto))
    )
}

fn field_symbol(dex: &DexFile, field: FieldIdx) -> String {
    let id = dex.field_id(field);
    format!("{}->{}:{}", dex.type_descriptor(id.class), dex.strings().get(id.name), dex.type_descriptor(id.type_))
}

fn class_descriptor(dex: &DexFile, class_idx: usize) -> String {
    dex.type_descriptor(dex.classes().header(class_idx).class_type).into_owned()
}

/// Members of `defining` that `kind` names, as `(symbol, id)` pairs in the DEX's own id order. `name` narrows
/// methods and fields to one member name.
fn members_of(dex: &DexFile, defining: &str, kind: RefKind, name: Option<&str>) -> Vec<(String, RefId)> {
    let Some(class) = dex.find_type_idx(defining) else {
        return Vec::new();
    };
    let name = match name {
        Some(name) => match dex.strings().find(name) {
            Some(index) => Some(index),
            None => return Vec::new(),
        },
        None => None,
    };
    match kind {
        RefKind::Method => dex
            .methods_of(class, name)
            .map(|method| (method_symbol(dex, method), RefId::Method(method)))
            .collect(),
        RefKind::Field => dex
            .fields_of(class, name)
            .map(|field| (field_symbol(dex, field), RefId::Field(field)))
            .collect(),
        RefKind::Type => Vec::new(),
    }
}

/// The single id a concrete descriptor names in one DEX file, if that file has it.
fn exact_id(dex: &DexFile, target: &Descriptor) -> Option<RefId> {
    match target.kind {
        RefKind::Type => dex.find_type_idx(&target.descriptor).map(RefId::Type),
        RefKind::Method => {
            let signature = target.signature.as_deref()?;
            let name = dex.strings().find(target.name.as_deref()?)?;
            let class = dex.find_type_idx(&target.defining_class)?;
            dex.methods_of(class, Some(name))
                .find(|&method| {
                    let id = dex.method_id(method);
                    dex.proto_descriptor(&dex.proto(id.proto)) == signature
                })
                .map(RefId::Method)
        }
        RefKind::Field => {
            let field_type = target.signature.as_deref()?;
            let name = dex.strings().find(target.name.as_deref()?)?;
            let class = dex.find_type_idx(&target.defining_class)?;
            dex.fields_of(class, Some(name))
                .find(|&field| dex.type_descriptor(dex.field_id(field).type_) == field_type)
                .map(RefId::Field)
        }
    }
}

/// One symbol's postings: the DEX files holding it, in APK order, with the id each file uses.
struct Batch {
    symbol: String,
    targets: Vec<(usize, RefId)>,
}

/// `ReferenceIndex.batchesFor`: the symbols an incoming query reads, in the order the Kotlin index emits them.
fn incoming_batches(loaded: &LoadedApk, target: &Descriptor, kind: Kind) -> Vec<Batch> {
    let kinds: Vec<RefKind> = if kind == Kind::All && target.kind == RefKind::Type {
        vec![RefKind::Type, RefKind::Method, RefKind::Field]
    } else {
        vec![target.kind]
    };
    let mut batches = Vec::new();
    for ref_kind in kinds {
        if kind == Kind::All && target.kind == RefKind::Type && ref_kind != RefKind::Type {
            // Members of the target class, sorted by symbol.
            let mut grouped: BTreeMap<String, Vec<(usize, RefId)>> = BTreeMap::new();
            for (entry, loaded_entry) in loaded.entries.iter().enumerate() {
                for (symbol, id) in members_of(&loaded_entry.dex, &target.defining_class, ref_kind, None) {
                    grouped.entry(symbol).or_default().push((entry, id));
                }
            }
            batches.extend(grouped.into_iter().map(|(symbol, targets)| Batch { symbol, targets }));
        } else if target.kind == RefKind::Method && target.signature.is_none() {
            // Every overload of `Lclass;->name`, sorted by symbol.
            let name = target.name.as_deref().unwrap_or_default();
            let prefix = format!("{}->{}(", target.defining_class, name);
            let mut grouped: BTreeMap<String, Vec<(usize, RefId)>> = BTreeMap::new();
            for (entry, loaded_entry) in loaded.entries.iter().enumerate() {
                for (symbol, id) in members_of(&loaded_entry.dex, &target.defining_class, RefKind::Method, Some(name)) {
                    if symbol.starts_with(&prefix) {
                        grouped.entry(symbol).or_default().push((entry, id));
                    }
                }
            }
            batches.extend(grouped.into_iter().map(|(symbol, targets)| Batch { symbol, targets }));
        } else {
            let targets = loaded
                .entries
                .iter()
                .enumerate()
                .filter_map(|(entry, loaded_entry)| exact_id(&loaded_entry.dex, target).map(|id| (entry, id)))
                .collect();
            batches.push(Batch { symbol: target.descriptor.clone(), targets });
        }
    }
    batches
}

/// A method of one DEX file that holds at least one matching instruction.
#[derive(Clone, Copy)]
struct Located {
    class_idx: usize,
    method: MethodIdx,
    kind: MethodKind,
    position: usize,
}

/// Every method that references `id`, in class-then-method order. The ref index prunes methods for method
/// and field ids; type ids are found by a full scan.
fn locate(loaded: &LoadedApk, dex: &DexFile, id: RefId, apk: &str) -> Result<Vec<Located>, Failure> {
    let hazard = api20_hazard(loaded);
    let query = match id {
        RefId::Method(method) if !hazard => RefQuery::all_of([RefKey::Method(method)]),
        RefId::Field(field) if !hazard => RefQuery::all_of([RefKey::Field(field)]),
        _ => RefQuery::default(),
    };
    let candidates = dex
        .scan_methods_collect(&query, |view| {
            let mut found = false;
            let mut odd = false;
            view.for_each_instruction(|insn| {
                odd |= api20_hazard_opcode_of(insn.opcode());
                found |= match id {
                    RefId::Method(method) => insn.method_ref() == Some(method),
                    RefId::Field(field) => insn.field_ref() == Some(field),
                    RefId::Type(ty) => insn.type_ref() == Some(ty),
                };
                // A method with odd framing is decided by the re-framed rows below.
                !(found && !hazard)
            })?;
            Ok((found || odd).then_some((
                Located {
                    class_idx: view.class_idx,
                    method: view.method,
                    kind: view.kind,
                    position: view.method_pos,
                },
                odd,
            )))
        })
        .map_err(|error| scan_failed(apk, &error))?;
    let mut located = Vec::with_capacity(candidates.len());
    for (candidate, odd) in candidates {
        if odd {
            let Some(code) = decode_code(dex, candidate.class_idx, candidate.position, candidate.kind, apk)? else {
                continue;
            };
            if !rows(&code)?.iter().any(|row| row.reference == Some(id)) {
                continue;
            }
        }
        located.push(candidate);
    }
    Ok(located)
}

fn api20_hazard_opcode_of(op: Option<u16>) -> bool {
    op.is_none_or(api20_hazard_opcode)
}

/// Every method that invokes exactly `class->name signature` (`signature` is `(params)return`), as
/// `(entry, method)` pairs. Uses the same per-DEX ref index and exact-id lookup as incoming `xref`;
/// a reference through a subclass is not followed, matching `xref`.
pub(super) fn exact_method_callers(
    loaded: &LoadedApk,
    class: &str,
    name: &str,
    signature: &str,
    apk: &str,
) -> Result<Vec<(usize, MethodIdx)>, Failure> {
    let target = Descriptor {
        kind: RefKind::Method,
        defining_class: class.to_string(),
        name: Some(name.to_string()),
        signature: Some(signature.to_string()),
        descriptor: format!("{class}->{name}{signature}"),
        is_defined_in_apk: true,
    };
    let mut callers = Vec::new();
    for (entry, loaded_entry) in loaded.entries.iter().enumerate() {
        if let Some(id) = exact_id(&loaded_entry.dex, &target) {
            callers.extend(locate(loaded, &loaded_entry.dex, id, apk)?.into_iter().map(|found| (entry, found.method)));
        }
    }
    Ok(callers)
}

fn decode_code(
    dex: &DexFile,
    class_idx: usize,
    position: usize,
    kind: MethodKind,
    apk: &str,
) -> Result<Option<CodeItem>, Failure> {
    dex.decode_method_at(class_idx, position, kind)
        .map(|method| method.and_then(|method| method.code).map(|code| code.as_ref().clone()))
        .map_err(|error| scan_failed(apk, &error))
}

/// One instruction as dexlib2's API-20 table frames it: its opcode record, width in code units, and the pool
/// member it references. A method holding ODEX-range opcodes is re-framed by [`cfg::Body`], so the rows are
/// the JVM's even there.
struct Row {
    info: &'static OpcodeInfo,
    width: u32,
    reference: Option<RefId>,
}

fn rows(code: &CodeItem) -> Result<Vec<Row>, Failure> {
    let body = cfg::Body::new(code)?;
    Ok((0..body.len())
        .map(|index| {
            let info = body.info(index);
            let width = match info.format.width() {
                0 => body.instruction(index).code_units(),
                width => u32::try_from(width).unwrap_or(0),
            };
            let reference = match info.reference {
                Pool::Method => body.method_ref(index).map(RefId::Method),
                Pool::Field => body.field_ref(index).map(RefId::Field),
                Pool::Type => body.type_ref(index).map(RefId::Type),
                Pool::None | Pool::String | Pool::MethodProto | Pool::CallSite | Pool::MethodHandle => None,
            };
            Row { info, width, reference }
        })
        .collect())
}

/// Whether an opcode byte decodes differently under the API-20 table than reseam reads it: the ODEX range
/// 0xe3-0xf9, or a byte the table does not know. (0xfa-0xff are the real DEX 038+ forms; see `opcodes.rs`.)
fn api20_hazard_opcode(op: u16) -> bool {
    !cfg::framed_alike(Some(op))
}

/// Whether any method of the APK holds such an opcode. The ref index and reseam's framing cannot be trusted
/// for those methods, so incoming lookups scan every method and re-frame the odd ones. Cached per APK.
struct ApiHazard(bool);

fn api20_hazard(loaded: &LoadedApk) -> bool {
    loaded
        .cached(|apk| ApiHazard(apk.entries.iter().any(|entry| entry_has_hazard(&entry.dex))))
        .0
}

fn entry_has_hazard(dex: &DexFile) -> bool {
    matches!(
        dex.scan_methods_find(&RefQuery::default(), |view| {
            let mut hazard = false;
            view.for_each_instruction(|insn| {
                hazard = insn.opcode().is_none_or(api20_hazard_opcode);
                !hazard
            })?;
            Ok(hazard.then_some(()))
        }),
        Ok(Some(())) | Err(_)
    )
}

/// `(address, line)` for each line-number item dexlib2 would produce, in address order. dexlib2 emits one
/// per special opcode; advance-pc and advance-line only move the state.
fn line_table(code: &CodeItem) -> reseam_dex::Result<Vec<(u32, i32)>> {
    let Some(metadata) = code.debug_info() else {
        return Ok(Vec::new());
    };
    let info = metadata.read()?;
    let mut table = Vec::new();
    let mut address = 0u32;
    let mut line = info.line_start as i32;
    for bytecode in &info.bytecodes {
        match bytecode {
            DebugBytecode::EndSequence => break,
            DebugBytecode::AdvancePc { advance } => address = address.wrapping_add(*advance),
            DebugBytecode::AdvanceLine { advance } => line = line.wrapping_add(*advance),
            DebugBytecode::SpecialAdvance { line_advance, pc_advance } => {
                address = address.wrapping_add(*pc_advance);
                line = line.wrapping_add(*line_advance);
                table.push((address, line));
            }
            _ => {}
        }
    }
    Ok(table)
}

/// The line at `offset`: the last line-number item at or before it.
fn source_line(table: &[(u32, i32)], offset: u32) -> Option<i32> {
    let count = table.partition_point(|&(address, _)| address <= offset);
    count.checked_sub(1).map(|index| table[index].1)
}

/// One matching reference, as the compact line renders it.
struct Reference {
    enclosing_class: String,
    enclosing_method: String,
    opcode: &'static str,
    code_offset: u32,
    instruction_index: usize,
    source_line: Option<i32>,
    symbol: String,
}

impl Reference {
    fn compact(&self) -> String {
        let line = self.source_line.map_or_else(String::new, |line| format!(" line {line}"));
        format!(
            "{}->{} [{} @ offset {} (#{}){line}] -> {}",
            self.enclosing_class,
            self.enclosing_method,
            self.opcode,
            self.code_offset,
            self.instruction_index,
            self.symbol
        )
    }
}

/// The matching references in pagination order: counts every match, keeps only the requested page.
struct Window {
    apk: String,
    offset: i64,
    limit: i64,
    total: i64,
    refs: Vec<Reference>,
    notes: Vec<String>,
}

impl Window {
    fn new(request: &Request) -> Self {
        Self {
            apk: request.apk.clone(),
            offset: request.offset,
            limit: request.limit,
            total: 0,
            refs: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn record(&mut self, reference: impl FnOnce() -> Reference) -> Result<(), Failure> {
        if self.total == i64::from(i32::MAX) {
            return Err(Failure::new(
                "REFERENCE_QUERY_FAILED",
                format!("Reference count exceeded the supported JSON integer range while scanning APK '{}'.", self.apk),
                "Narrow the query with package_filter or opcode_filter, then retry.",
            ));
        }
        let index = self.total;
        self.total += 1;
        if index >= self.offset && (self.refs.len() as i64) < self.limit {
            self.refs.push(reference());
        }
        Ok(())
    }

    /// `FindReferences.page`: the total must fit an integer, and the next offset must too.
    fn finish(self) -> Result<Output, Failure> {
        if self.total > i64::from(i32::MAX) {
            return Err(Failure::new(
                "REFERENCE_QUERY_FAILED",
                "Reference count exceeded the supported JSON integer range.",
                "Narrow the query with package_filter or opcode_filter, then retry.",
            ));
        }
        let end = self.offset + self.refs.len() as i64;
        let has_more = end < self.total;
        let next_offset = if has_more {
            if end > i64::from(i32::MAX) {
                return Err(Failure::new(
                    "REFERENCE_QUERY_FAILED",
                    "Next pagination offset exceeded the supported integer range.",
                    "Narrow the query with package_filter or opcode_filter, then retry.",
                ));
            }
            Some(end)
        } else {
            None
        };
        Ok(Output {
            refs: self.refs,
            total: self.total,
            offset: self.offset,
            limit: self.limit,
            has_more,
            next_offset,
            notes: self.notes,
        })
    }
}

struct Output {
    refs: Vec<Reference>,
    total: i64,
    offset: i64,
    limit: i64,
    has_more: bool,
    next_offset: Option<i64>,
    notes: Vec<String>,
}

fn incoming_page(
    loaded: &LoadedApk,
    target: &Descriptor,
    request: &Request,
    filter: &OpcodeFilter,
) -> Result<Window, Failure> {
    let mut window = Window::new(request);
    for batch in incoming_batches(loaded, target, request.kind) {
        let Batch { symbol, targets } = batch;
        for (entry, id) in targets {
            let dex = &loaded.entries[entry].dex;
            for located in locate(loaded, dex, id, &request.apk)? {
                let Some(code) = decode_code(dex, located.class_idx, located.position, located.kind, &request.apk)?
                else {
                    continue;
                };
                let lines = line_table(&code).map_err(|error| scan_failed(&request.apk, &error))?;
                let class = class_descriptor(dex, located.class_idx);
                if let Some(package) = &request.package_filter
                    && !matches_package(&class, package)
                {
                    continue;
                }
                let enclosing_method = method_signature(dex, located.method);
                let mut offset = 0u32;
                for (index, row) in rows(&code)?.iter().enumerate() {
                    let start = offset;
                    let info = row.info;
                    offset = offset.wrapping_add(row.width);
                    if row.reference != Some(id) || !filter.matches(info.name) {
                        continue;
                    }
                    window.record(|| Reference {
                        enclosing_class: class.clone(),
                        enclosing_method: enclosing_method.clone(),
                        opcode: info.name,
                        code_offset: start,
                        instruction_index: index,
                        source_line: source_line(&lines, start),
                        symbol: symbol.clone(),
                    })?;
                }
            }
        }
    }
    Ok(window)
}

fn outgoing_page(
    loaded: &LoadedApk,
    resolution: &Resolution,
    request: &Request,
    filter: &OpcodeFilter,
) -> Result<Window, Failure> {
    let target = &resolution.target;
    if target.kind == RefKind::Field {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "Outgoing references require a concrete method or class target; fields do not contain executable bytecode.",
            "Use direction incoming for field readers/writers, or target the method that accesses the field.",
        ));
    }
    let mut window = Window::new(request);
    let Some(class) = resolution.class else {
        window
            .notes
            .push("Target is not defined in the APK, so no outgoing bytecode can be scanned.".to_string());
        return Ok(window);
    };
    let dex = loaded.dex(class);
    let slots = class_methods(dex, class.index).map_err(|error| scan_failed(&request.apk, &error))?;
    let selected: Vec<MethodSlot> = match target.kind {
        RefKind::Method if target.signature.is_none() => {
            let name = target.name.as_deref().unwrap_or_default();
            let matched: Vec<MethodSlot> = slots
                .into_iter()
                .filter(|slot| dex.strings().get(dex.method_id(slot.method).name) == name)
                .collect();
            if matched.is_empty() {
                return Err(target_not_found(target, &request.apk));
            }
            matched
        }
        RefKind::Method => slots.into_iter().filter(|slot| Some(slot.method) == resolution.method).collect(),
        _ => slots,
    };
    let class_name = class_descriptor(dex, class.index);
    for slot in selected {
        let Some(code) = decode_code(dex, class.index, slot.position, slot.kind, &request.apk)? else {
            continue;
        };
        let lines = line_table(&code).map_err(|error| scan_failed(&request.apk, &error))?;
        let enclosing_method = method_signature(dex, slot.method);
        let mut offset = 0u32;
        for (index, row) in rows(&code)?.iter().enumerate() {
            let start = offset;
            let info = row.info;
            offset = offset.wrapping_add(row.width);
            if !filter.matches(info.name) {
                continue;
            }
            let Some(referenced) = row.reference else {
                continue;
            };
            let (referenced_class, symbol) = match referenced {
                RefId::Method(method) => {
                    let id = dex.method_id(method);
                    (dex.type_descriptor(id.class).into_owned(), method_symbol(dex, method))
                }
                RefId::Field(field) => {
                    let id = dex.field_id(field);
                    (dex.type_descriptor(id.class).into_owned(), field_symbol(dex, field))
                }
                RefId::Type(ty) => {
                    let descriptor = dex.type_descriptor(ty).into_owned();
                    (descriptor.clone(), descriptor)
                }
            };
            if let Some(package) = &request.package_filter
                && !matches_package(&referenced_class, package)
            {
                continue;
            }
            window.record(|| Reference {
                enclosing_class: class_name.clone(),
                enclosing_method: enclosing_method.clone(),
                opcode: info.name,
                code_offset: start,
                instruction_index: index,
                source_line: source_line(&lines, start),
                symbol,
            })?;
        }
    }
    Ok(window)
}

/// `FindReferences.matchesPackage`: strips one leading `[` and `L`, then a prefix test.
fn matches_package(descriptor: &str, filter: &str) -> bool {
    let descriptor = descriptor.strip_prefix('[').unwrap_or(descriptor);
    let descriptor = descriptor.strip_prefix('L').unwrap_or(descriptor);
    descriptor.starts_with(filter.strip_prefix('L').unwrap_or(filter))
}

/// `diagnosticsFor`: status and notes, or `None` when there is nothing to say.
fn diagnostics_for(target: &Descriptor, direction: Direction, total: i64, extra: &[String]) -> Option<Value> {
    let mut notes = extra.to_vec();
    if !target.is_defined_in_apk {
        notes.push(format!(
            "Target '{}' is not defined in the APK; incoming references may still originate from APK code.",
            target.descriptor
        ));
    }
    if total == 0 {
        let relation = match direction {
            Direction::Incoming => "incoming references",
            Direction::Outgoing => "outgoing references",
        };
        notes.push(format!("Target '{}' has 0 {relation} after the requested filters.", target.descriptor));
    }
    if notes.is_empty() {
        return None;
    }
    notes.truncate(MAX_DIAGNOSTIC_NOTES);
    let status = if target.is_defined_in_apk { "FOUND_IN_APK" } else { "FRAMEWORK_OR_EXTERNAL" };
    Some(json!({ "notes": notes, "target_status": status }))
}

fn respond(request: &Request, target: &Descriptor, window: Window, table: bool) -> CommandResult {
    let output = window.finish()?;
    let diagnostics = diagnostics_for(target, request.direction, output.total, &output.notes);
    let lines: Vec<String> = output.refs.iter().map(Reference::compact).collect();
    let compact = compact_no_matches(lines.join("\n"), table);

    let mut resolved = serde_json::Map::new();
    resolved.insert("kind".into(), json!(target.kind.wire()));
    resolved.insert("defining_class".into(), json!(target.defining_class));
    resolved.insert("descriptor".into(), json!(target.descriptor));
    resolved.insert("is_defined_in_apk".into(), json!(target.is_defined_in_apk));
    if let Some(name) = &target.name {
        resolved.insert("name".into(), json!(name));
    }
    let structured = json!({
        "apk": request.apk,
        "target": request.target,
        "resolved_target": Value::Object(resolved),
        "direction": request.direction.wire(),
        "kind": request.kind.wire(),
        "format": "compact",
        "references": lines,
        "pagination": {
            "total_count": output.total,
            "offset": output.offset,
            "limit": output.limit,
            "has_more": output.has_more,
            "next_offset": output.next_offset,
        },
        "diagnostics": diagnostics.unwrap_or(Value::Null),
    });
    Ok(DispatchResult::new(structured, compact))
}

/// `OpcodeFilter`: the normalized filter values, validated against every dexlib2 opcode and the families.
struct OpcodeFilter {
    values: Vec<String>,
}

impl OpcodeFilter {
    fn parse(raw: &[String]) -> Result<Self, Failure> {
        let mut values: Vec<String> = Vec::with_capacity(raw.len());
        for (index, value) in raw.iter().enumerate() {
            if value.is_empty() || utf16_len(value) > MAX_OPCODE_FILTER_LENGTH {
                return Err(Failure::new(
                    "UNKNOWN_OPCODE_FILTER",
                    format!("opcode_filter[{index}] must be a non-empty opcode or opcode family."),
                    "Use a Dalvik opcode such as INVOKE_STATIC, IGET_OBJECT, or a documented family such as INVOKE.",
                ));
            }
            let normalized = normalize_filter(value);
            if !values.contains(&normalized) {
                values.push(normalized);
            }
        }
        if let Some(unknown) = values
            .iter()
            .find(|value| !OPCODE_FAMILIES.contains(&value.as_str()) && !is_opcode_name(value))
        {
            return Err(Failure::new(
                "UNKNOWN_OPCODE_FILTER",
                format!("Unknown opcode filter '{unknown}'."),
                "Use a valid dexlib2 opcode name or one of INVOKE, IGET, IPUT, SGET, SPUT, FIELD_READ, FIELD_WRITE.",
            ));
        }
        Ok(Self { values })
    }

    fn matches(&self, opcode: &str) -> bool {
        if self.values.is_empty() {
            return true;
        }
        self.values.iter().any(|filter| match filter.as_str() {
            family @ ("INVOKE" | "IGET" | "IPUT" | "SGET" | "SPUT") => {
                opcode == family || opcode.starts_with(&format!("{family}_"))
            }
            "FIELD_READ" => ["IGET", "SGET"]
                .iter()
                .any(|family| opcode == *family || opcode.starts_with(&format!("{family}_"))),
            "FIELD_WRITE" => ["IPUT", "SPUT"]
                .iter()
                .any(|family| opcode == *family || opcode.starts_with(&format!("{family}_"))),
            exact => opcode == exact,
        })
    }
}

/// `OpcodeFilter.normalize`: uppercase, with `-` and `/` as `_`. No trimming, unlike the table's own name lookup.
fn normalize_filter(value: &str) -> String {
    value.to_uppercase().replace(['-', '/'], "_")
}

/// Whether a normalized filter names a dexlib2 opcode. Padded names never match, as in Kotlin.
fn is_opcode_name(value: &str) -> bool {
    value.trim() == value && opcodes::is_dexlib2_opcode_name(value)
}

fn scan_failed(apk: &str, error: &DexError) -> Failure {
    Failure::new(
        "REFERENCE_SCAN_FAILED",
        format!("Could not scan bytecode in APK '{apk}': {}", safe_message(&error.to_string())),
        "Replace or re-obtain the APK, then retry the reference query.",
    )
}

/// `DexRepository`-independent UTF-16 length, as Kotlin's `String.length` counts.
fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `Character.isWhitespace` for the characters a package filter can contain.
fn java_is_whitespace(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | '\u{001C}'..='\u{001F}')
        || (c.is_whitespace() && !matches!(c, '\u{00A0}' | '\u{0085}' | '\u{2007}' | '\u{202F}'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(target: &str, kind: Kind) -> Result<Descriptor, Failure> {
        parse_descriptor(target, kind)
    }

    #[test]
    fn parses_canonical_method_field_and_type_descriptors() {
        let method = descriptor("Ljava/lang/String;->length()I", Kind::Auto).unwrap();
        assert_eq!(method.kind, RefKind::Method);
        assert_eq!(method.name.as_deref(), Some("length"));
        assert_eq!(method.signature.as_deref(), Some("()I"));
        assert_eq!(method.descriptor, "Ljava/lang/String;->length()I");

        let field = descriptor("Lcom/x/Y;->count:I", Kind::Field).unwrap();
        assert_eq!(field.kind, RefKind::Field);
        assert_eq!(field.signature.as_deref(), Some("I"));

        let class = descriptor("Lcom/x/Y;", Kind::Auto).unwrap();
        assert_eq!(class.kind, RefKind::Type);
        assert!(class.name.is_none());

        let array = descriptor("[Lcom/x/Y;", Kind::Type).unwrap();
        assert_eq!(array.kind, RefKind::Type);
    }

    #[test]
    fn parses_method_prefixes_and_rejects_bad_descriptors() {
        let prefix = descriptor("Lcom/x/Y;-><init>", Kind::Method).unwrap();
        assert_eq!(prefix.signature, None);
        assert_eq!(prefix.descriptor, "Lcom/x/Y;-><init>");

        for bad in [
            "",
            "Lcom/x/Y;->m(I)",
            "Lcom/x/Y;->m(V)V",
            "Lcom/x/Y;->m()V->x",
            "Lcom/x/Y;->m(I)V)",
            "x->m()V",
            "[Q",
            "Lcom//Y;->m()V",
            "Lcom/x/Y;->m(I",
        ] {
            let error = descriptor(bad, Kind::Auto).err().unwrap_or_else(|| panic!("accepted {bad:?}"));
            assert_eq!(error.code, "INVALID_DESCRIPTOR", "{bad:?}");
        }
    }

    #[test]
    fn kind_must_match_the_descriptor() {
        let error = descriptor("Lcom/x/Y;->count:I", Kind::Method).err().unwrap();
        assert_eq!(error.message, "Malformed target descriptor 'Lcom/x/Y;->count:I': Target descriptor is field, but kind 'method' was requested.");
        assert!(descriptor("Lcom/x/Y;", Kind::All).is_ok());
    }

    #[test]
    fn enum_values_match_case_insensitively_with_dashes_as_underscores() {
        let choices = [("incoming", Direction::Incoming), ("outgoing", Direction::Outgoing)];
        assert!(matches!(
            parse_enum(Some("OUTGOING".into()), &choices, Direction::Incoming, "Direction"),
            Ok(Direction::Outgoing)
        ));
        let error = parse_enum(Some("sideways".into()), &choices, Direction::Incoming, "Direction").err().unwrap();
        assert_eq!(error.message, "Invalid Direction value 'sideways'.");
        assert_eq!(error.recovery, "Use one of: incoming, outgoing.");
    }

    #[test]
    fn opcode_filter_families_and_names() {
        let filter = OpcodeFilter::parse(&["invoke".to_string(), "IGET_OBJECT".to_string()]).unwrap();
        assert!(filter.matches("INVOKE_STATIC"));
        assert!(filter.matches("INVOKE"));
        assert!(!filter.matches("INVOKED"));
        assert!(filter.matches("IGET_OBJECT"));
        assert!(!filter.matches("IGET"));

        let fields = OpcodeFilter::parse(&["FIELD-READ".to_string()]).unwrap();
        assert!(fields.matches("SGET_OBJECT") && fields.matches("IGET_WIDE") && !fields.matches("IPUT"));

        let error = OpcodeFilter::parse(&["NOT_AN_OPCODE".to_string()]).err().unwrap();
        assert_eq!(error.message, "Unknown opcode filter 'NOT_AN_OPCODE'.");
        assert!(OpcodeFilter::parse(&[" INVOKE_STATIC".to_string()]).is_err());
        assert!(OpcodeFilter::parse(&["INVOKE_POLYMORPHIC".to_string()]).is_ok());
    }

    #[test]
    fn opcode_names_follow_the_api20_table() {
        assert_eq!(opcodes::dexlib2_opcode_name(0x6e), Some("INVOKE_VIRTUAL"));
        assert_eq!(opcodes::dexlib2_opcode_name(0x0100), Some("PACKED_SWITCH_PAYLOAD"));
        assert_eq!(opcodes::dexlib2_opcode_name(0xf8), Some("INVOKE_VIRTUAL_QUICK"));
        assert_eq!(opcodes::dexlib2_opcode_name(0xfa), Some("INVOKE_POLYMORPHIC"));
        assert_eq!(opcodes::dexlib2_opcode_name(0xfe), Some("CONST_METHOD_HANDLE"));
        assert!(api20_hazard_opcode(0xf2) && api20_hazard_opcode(0xe3));
        assert!(!api20_hazard_opcode(0xfa) && !api20_hazard_opcode(0xfe));
        assert!(!api20_hazard_opcode(0x6e) && !api20_hazard_opcode(0x0100));
        // The ODEX range is the reason xref forwards to the JVM: reseam reads 0xfa as invoke-polymorphic.
        assert_eq!(opcodes::dexlib2_opcode_info(0xf8).map(|info| info.format.width()), Some(3));
        assert_eq!(opcodes::dexlib2_opcode_info(0xfa).map(|info| info.format.width()), Some(4));
    }

    #[test]
    fn printed_opcode_names_are_the_normalized_smali_spellings() {
        // Kotlin prints `normalizeOpcode(opcode.name)`, where `opcode.name` is dexlib2's smali spelling. The
        // compact line and the filter use `OpcodeInfo::name`, which must equal that for every opcode.
        for info in opcodes::OPCODES.iter() {
            assert_eq!(opcodes::normalize_opcode_name(info.smali), info.name, "{}", info.smali);
        }
    }

    #[test]
    fn package_prefix_strips_array_and_class_markers() {
        assert!(matches_package("Lcom/x/Y;", "Lcom/x/"));
        assert!(matches_package("Lcom/x/Y;", "com/x/"));
        assert!(matches_package("[Lcom/x/Y;", "com/x"));
        assert!(!matches_package("Lcom/xx/Y;", "com/x/"));
    }

    #[test]
    fn source_line_uses_the_last_item_at_or_before_the_offset() {
        let table = [(0u32, 10i32), (4, 12), (4, 13), (9, 20)];
        assert_eq!(source_line(&table, 0), Some(10));
        assert_eq!(source_line(&table, 3), Some(10));
        assert_eq!(source_line(&table, 4), Some(13));
        assert_eq!(source_line(&table, 100), Some(20));
        assert_eq!(source_line(&[], 5), None);
        assert_eq!(source_line(&[(5, 1)], 4), None);
    }

    #[test]
    fn compact_line_matches_the_kotlin_layout() {
        let with_line = Reference {
            enclosing_class: "Lcom/x/A;".into(),
            enclosing_method: "run()V".into(),
            opcode: "INVOKE_VIRTUAL",
            code_offset: 12,
            instruction_index: 5,
            source_line: Some(42),
            symbol: "Ljava/lang/String;->length()I".into(),
        };
        assert_eq!(
            with_line.compact(),
            "Lcom/x/A;->run()V [INVOKE_VIRTUAL @ offset 12 (#5) line 42] -> Ljava/lang/String;->length()I"
        );
        let without = Reference { source_line: None, ..with_line };
        assert_eq!(
            without.compact(),
            "Lcom/x/A;->run()V [INVOKE_VIRTUAL @ offset 12 (#5)] -> Ljava/lang/String;->length()I"
        );
    }

    #[test]
    fn diagnostics_follow_definition_and_totals() {
        let external = descriptor("Ljava/lang/String;->length()I", Kind::Method).unwrap();
        let notes = diagnostics_for(&external, Direction::Incoming, 0, &[]).unwrap();
        assert_eq!(notes["target_status"], "FRAMEWORK_OR_EXTERNAL");
        assert_eq!(notes["notes"].as_array().map(Vec::len), Some(2));

        let mut defined = external.clone();
        defined.is_defined_in_apk = true;
        assert!(diagnostics_for(&defined, Direction::Incoming, 3, &[]).is_none());
        assert_eq!(
            diagnostics_for(&defined, Direction::Outgoing, 0, &[]).unwrap()["notes"][0],
            "Target 'Ljava/lang/String;->length()I' has 0 outgoing references after the requested filters."
        );
        assert_eq!(target_not_found(&defined, "/a.apk").message, "Method 'Ljava/lang/String;->length()I' was not found in APK '/a.apk'.");
    }
}
