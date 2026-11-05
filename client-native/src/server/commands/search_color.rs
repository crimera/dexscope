//! `search_color`: one ARGB colour in DEX bytecode and in compiled resources.
//!
//! Ports `ColorSearch.kt` and `dispatchColor`. The bytecode scan follows the Kotlin code
//! instruction by instruction (including its block-local constant tracking); the resource half
//! is `ResolveResource.searchResolvedValues` with style items. Bytecode this port cannot decode
//! the way dexlib2 does, such as ART-only opcodes, is reported as `DEX_PARSE_FAILED`.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use reseam_dex::{DexFile, EncodedMethod, Instruction};
use serde_json::{Map, Value, json};

use super::opcodes::{Format, dexlib2_opcode_info};
use super::resolve_resource::{ValueMatch, cmp_utf16, search_resolved_values};
use crate::server::Ctx;
use crate::server::apk::LoadedApk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_LIMIT: i32 = 100;
const MAX_LIMIT: i32 = 500;
const UINT32_MASK: i64 = 0xffff_ffff;

type R<T> = Result<T, Failure>;

/// A method body or class the scan cannot decode the way dexlib2 does.
fn unsupported() -> Failure {
    Failure::new(
        "DEX_PARSE_FAILED",
        "Could not scan DEX classes: unsupported or malformed bytecode.",
        "Replace or re-obtain the APK, then retry the search.",
    )
}

const SETS_REGISTER: &[u16] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x13,
    0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x2d,
    0x2e, 0x2f, 0x30, 0x31, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x52, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
    0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
    0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac,
    0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
    0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
    0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2,
];

const SETS_WIDE_REGISTER: &[u16] = &[
    0x04, 0x05, 0x06, 0x0b, 0x16, 0x17, 0x18, 0x19, 0x45, 0x53, 0x61, 0x7d, 0x7e, 0x80, 0x81,
    0x83, 0x86, 0x88, 0x89, 0x8b, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4,
    0xa5, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3,
    0xc4, 0xc5, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
];

const GROUPS: [&str; 6] =
    ["narrow_int", "wide_raw", "compose_packed_srgb", "compose_build_pattern", "const_string", "array_payload"];
const NARROW_INT: usize = 0;
const WIDE_RAW: usize = 1;
const COMPOSE_PACKED: usize = 2;
const COMPOSE_BUILD: usize = 3;
const CONST_STRING: usize = 4;
const ARRAY_PAYLOAD: usize = 5;

#[derive(Clone)]
struct Occurrence {
    class: String,
    method: String,
    code_offset: u32,
    opcode: String,
    literal: String,
    width_bits: Option<u32>,
    array_index: Option<u32>,
    related_offset: Option<u32>,
    related_opcode: Option<String>,
    store_target: Option<String>,
}

impl Occurrence {
    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("class".into(), json!(self.class));
        map.insert("method".into(), json!(self.method));
        map.insert("code_offset".into(), json!(self.code_offset));
        map.insert("opcode".into(), json!(self.opcode));
        map.insert("literal".into(), json!(self.literal));
        map.insert("width_bits".into(), json!(self.width_bits));
        if let Some(index) = self.array_index {
            map.insert("array_index".into(), json!(index));
        }
        if let Some(offset) = self.related_offset {
            map.insert("related_offset".into(), json!(offset));
        }
        if let Some(opcode) = &self.related_opcode {
            map.insert("related_opcode".into(), json!(opcode));
        }
        if let Some(target) = &self.store_target {
            map.insert("store_target".into(), json!(target));
        }
        Value::Object(map)
    }

    fn text(&self) -> String {
        format!(
            "{}->{} @ 0x{:x} {} {}{}",
            self.class,
            self.method,
            self.code_offset,
            self.opcode,
            self.literal,
            self.store_target.as_ref().map(|target| format!(" -> {target}")).unwrap_or_default()
        )
    }
}

/// `dispatchColor`.
pub fn search_color(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let color = args.required_string(&["color"])?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            "Use a limit within the documented range.",
        ));
    }
    let limit = limit as usize;
    let argb = parse_color(&color)?;
    let loaded = ctx.repo.load(&apk)?;
    let mut groups: Vec<Vec<Occurrence>> = vec![Vec::new(); GROUPS.len()];
    scan_classes(&loaded, argb, &mut groups)?;

    let matches = match search_resolved_values(ctx, &apk, &format_color(argb), None, true) {
        Ok(matches) => matches,
        Err(failure) if failure.code == "NO_RESOURCES" => Vec::new(),
        Err(failure) => return Err(failure),
    };
    let colors = color_resources(&matches);
    let styles = style_resources(&matches);

    let mut occurrences = Map::new();
    let mut truncated = Map::new();
    let mut shown: Vec<Vec<Occurrence>> = Vec::new();
    for (name, mut hits) in GROUPS.iter().zip(groups) {
        hits.sort_by(|a, b| {
            a.class
                .cmp(&b.class)
                .then_with(|| a.method.cmp(&b.method))
                .then_with(|| a.code_offset.cmp(&b.code_offset))
                .then_with(|| a.array_index.map_or(-1, i64::from).cmp(&b.array_index.map_or(-1, i64::from)))
        });
        truncated.insert((*name).to_string(), json!(hits.len() > limit));
        hits.truncate(limit);
        occurrences.insert((*name).to_string(), Value::Array(hits.iter().map(Occurrence::to_json).collect()));
        shown.push(hits);
    }
    let resources_truncated = json!({"colors": colors.len() > limit, "styles": styles.len() > limit});
    let shown_colors: Vec<&ColorRow> = colors.iter().take(limit).collect();
    let shown_styles: Vec<&StyleRow> = styles.iter().take(limit).collect();

    let structured = json!({
        "query": color,
        "argb": format_color(argb),
        "occurrences": Value::Object(occurrences),
        "truncated": Value::Object(truncated),
        "resources": {
            "colors": shown_colors.iter().map(|c| json!({
                "id": c.id, "package": c.package, "name": c.name, "config": c.config, "value": c.value,
            })).collect::<Vec<_>>(),
            "styles": shown_styles.iter().map(|s| json!({
                "package": s.package, "style": s.style, "attribute": s.attribute, "config": s.config, "value": s.value,
            })).collect::<Vec<_>>(),
        },
        "resources_truncated": resources_truncated,
    });

    let mut lines: Vec<String> = Vec::new();
    for (name, hits) in GROUPS.iter().zip(&shown) {
        for hit in hits {
            lines.push(format!("{name}: {}", hit.text()));
        }
        if structured["truncated"][*name] == json!(true) {
            lines.push(format!("{name}: truncated"));
        }
    }
    for c in &shown_colors {
        lines.push(format!("resource: {} {}:color/{} ({}) = {}", c.id, c.package, c.name, c.config, c.value));
    }
    for s in &shown_styles {
        lines.push(format!("style: {}:style/{} {} ({}) = {}", s.package, s.style, s.attribute, s.config, s.value));
    }
    if colors.len() > limit {
        lines.push("resource: color entries truncated".to_string());
    }
    if styles.len() > limit {
        lines.push("style: entries truncated".to_string());
    }
    let compact = if lines.is_empty() { "NO_MATCH".to_string() } else { lines.join("\n") };
    Ok(DispatchResult::new(structured, compact))
}

/// `ColorSearch.parseColor`.
fn parse_color(raw: &str) -> R<i32> {
    let value = raw.trim();
    let hex = |text: &str, count: usize| text.len() == count && text.chars().all(|c| c.is_ascii_hexdigit());
    let number = |text: &str| u32::from_str_radix(text, 16).ok();
    let parsed = match (value.strip_prefix('#'), value.get(..2)) {
        (Some(rest), _) if hex(rest, 6) => number(rest).map(|n| (0xff00_0000 | n) as i32),
        (Some(rest), _) if hex(rest, 8) => number(rest).map(|n| n as i32),
        (_, Some(prefix)) if prefix.eq_ignore_ascii_case("0x") && hex(&value[2..], 8) => {
            number(&value[2..]).map(|n| n as i32)
        }
        _ => None,
    };
    parsed.ok_or_else(|| {
        Failure::new(
            "INVALID_ARGUMENT",
            format!("color '{raw}' must be #RRGGBB, #AARRGGBB, or 0xAARRGGBB."),
            "Provide a six- or eight-digit hexadecimal Android color.",
        )
    })
}

fn format_color(argb: i32) -> String {
    format!("#{:08X}", argb as u32)
}

struct ColorRow {
    id: String,
    package: String,
    name: String,
    config: String,
    value: String,
}

struct StyleRow {
    package: String,
    style: String,
    attribute: String,
    config: String,
    value: String,
}

fn color_configuration(configuration: &str) -> String {
    if configuration == "()" {
        "default".to_string()
    } else {
        configuration.strip_prefix('(').unwrap_or(configuration).strip_suffix(')').unwrap_or(configuration).to_string()
    }
}

fn color_resources(matches: &[ValueMatch]) -> Vec<ColorRow> {
    let mut rows: Vec<ColorRow> = matches
        .iter()
        .filter(|m| m.kind == "color")
        .map(|m| ColorRow {
            id: super::arsc::hex_id(m.id),
            package: m.package.clone(),
            name: m.name.clone(),
            config: color_configuration(&m.configuration),
            value: m.resolved_value.clone().unwrap_or_else(|| m.value.clone()),
        })
        .collect();
    rows.sort_by(|a, b| {
        cmp_utf16(&a.package, &b.package).then_with(|| cmp_utf16(&a.name, &b.name)).then_with(|| cmp_utf16(&a.config, &b.config))
    });
    rows
}

fn style_resources(matches: &[ValueMatch]) -> Vec<StyleRow> {
    let mut rows: Vec<StyleRow> = matches
        .iter()
        .filter(|m| m.kind == "style" && m.attribute.is_some())
        .map(|m| StyleRow {
            package: m.package.clone(),
            style: m.name.clone(),
            attribute: m.attribute.clone().unwrap_or_default(),
            config: color_configuration(&m.configuration),
            value: m.resolved_value.clone().unwrap_or_else(|| m.value.clone()),
        })
        .collect();
    rows.sort_by(|a, b| {
        cmp_utf16(&a.package, &b.package)
            .then_with(|| cmp_utf16(&a.style, &b.style))
            .then_with(|| cmp_utf16(&a.attribute, &b.attribute))
            .then_with(|| cmp_utf16(&a.config, &b.config))
    });
    rows
}

// ---------------------------------------------------------------------------------------------
// The bytecode scan.
// ---------------------------------------------------------------------------------------------

fn scan_classes(loaded: &LoadedApk, argb: i32, groups: &mut [Vec<Occurrence>]) -> R<()> {
    let mut classes: Vec<(String, crate::server::apk::ClassRef)> =
        loaded.classes().map(|class| (loaded.descriptor(class), class)).collect();
    classes.sort_by(|a, b| a.0.cmp(&b.0));
    let color_text = Regex::new(r"(?i)^#(?:[0-9a-f]{6}|[0-9a-f]{8})$").map_err(|_| unsupported())?;
    for (descriptor, class) in classes {
        let dex = loaded.dex(class);
        let def = dex.classes().read(class.index, dex.parse_options()).map_err(|_| unsupported())?;
        let Some(data) = def.class_data.as_deref() else { continue };
        let mut methods: Vec<(String, &EncodedMethod)> = data
            .direct_methods
            .iter()
            .chain(&data.virtual_methods)
            .map(|method| (method_signature(dex, method), method))
            .collect();
        methods.sort_by(|a, b| a.0.cmp(&b.0));
        for (signature, method) in methods {
            let Some(code) = method.code() else { continue };
            scan_method(dex, &descriptor, &signature, code, argb, &color_text, groups)?;
        }
    }
    Ok(())
}

fn method_signature(dex: &DexFile, method: &EncodedMethod) -> String {
    let id = dex.method_id(method.method);
    format!("{}{}", dex.strings().get(id.name), dex.proto_descriptor(&dex.proto(id.proto)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    None,
    One,
    Two,
    Three,
    Five,
    Range,
}

fn shape_of(format: Format) -> Shape {
    match format {
        Format::F11n | Format::F11x | Format::F21c | Format::F21ih | Format::F21lh | Format::F21s | Format::F21t
        | Format::F31c | Format::F31i | Format::F31t | Format::F51l => Shape::One,
        Format::F12x | Format::F22b | Format::F22c | Format::F22cs | Format::F22s | Format::F22t | Format::F22x
        | Format::F32x => Shape::Two,
        Format::F23x => Shape::Three,
        Format::F35c | Format::F35mi | Format::F35ms | Format::F45cc => Shape::Five,
        Format::F3rc | Format::F3rmi | Format::F3rms | Format::F4rcc => Shape::Range,
        _ => Shape::None,
    }
}

struct Located<'a> {
    offset: u32,
    instruction: &'a Instruction,
    opcode: u16,
    /// `opcode.name.uppercase().replace('-', '_')`.
    name: String,
    shape: Shape,
}

#[derive(Clone)]
struct WideOrigin {
    value: i64,
    register: i32,
    offset: u32,
    opcode: String,
}

fn scan_method(
    dex: &DexFile,
    class: &str,
    method: &str,
    code: &reseam_dex::CodeItem,
    argb: i32,
    color_text: &Regex,
    groups: &mut [Vec<Occurrence>],
) -> R<()> {
    let instructions = code.instructions();
    let mut located: Vec<Located<'_>> = Vec::with_capacity(instructions.len());
    let mut offset = 0u32;
    for instruction in instructions {
        // ART-only and ODEX opcodes decode differently under dexlib2's default table.
        let opcode = instruction.opcode().ok_or_else(unsupported)?;
        if (0xe3..0x100).contains(&opcode) {
            return Err(unsupported());
        }
        let info = dexlib2_opcode_info(opcode).ok_or_else(unsupported)?;
        located.push(Located {
            offset,
            instruction,
            opcode,
            name: info.smali.to_uppercase().replace('-', "_"),
            shape: shape_of(info.format),
        });
        offset += instruction.code_units();
    }

    let block_starts = basic_block_starts(&located, code);
    let mut block_ids = vec![0usize; located.len()];
    let mut block_id = 0usize;
    let mut integer_constants: HashMap<i32, i64> = HashMap::new();
    let mut wide_constants: HashMap<i32, WideOrigin> = HashMap::new();

    for (index, location) in located.iter().enumerate() {
        if block_starts.contains(&location.offset) && index > 0 {
            block_id += 1;
            integer_constants.clear();
            wide_constants.clear();
        }
        block_ids[index] = block_id;
        let instruction = location.instruction;
        let name = location.name.as_str();
        let make = |group: &mut Vec<Occurrence>, literal: i64, width: u32, array_index: Option<u32>| {
            group.push(Occurrence {
                class: class.to_string(),
                method: method.to_string(),
                code_offset: location.offset,
                opcode: location.name.clone(),
                literal: format_literal(literal, width),
                width_bits: Some(width),
                array_index,
                related_offset: None,
                related_opcode: None,
                store_target: None,
            });
        };

        // NarrowLiteralInstruction.
        if matches!(location.opcode, 0x12..=0x15) {
            let literal = instruction.literal().unwrap_or(0) as i32;
            if name.starts_with("CONST") && !name.starts_with("CONST_WIDE") && literal == argb {
                make(&mut groups[NARROW_INT], i64::from(literal), 32, None);
            }
        }
        // WideLiteralInstruction.
        if matches!(location.opcode, 0x16..=0x19) && name.starts_with("CONST_WIDE") {
            let literal = instruction.literal().unwrap_or(0);
            if is_raw_color(literal, argb) {
                make(&mut groups[WIDE_RAW], literal, 64, None);
            }
            if literal == packed_color(argb) {
                make(&mut groups[COMPOSE_PACKED], literal, 64, None);
            }
        }
        // StringReference.
        if matches!(location.opcode, 0x1a | 0x1b) {
            if let Some(string) = instruction.string_ref() {
                let text = dex.strings().get(string);
                if color_text.is_match(&text) && color_of_text(&text) == argb {
                    groups[CONST_STRING].push(Occurrence {
                        class: class.to_string(),
                        method: method.to_string(),
                        code_offset: location.offset,
                        opcode: location.name.clone(),
                        literal: text.into_owned(),
                        width_bits: None,
                        array_index: None,
                        related_offset: None,
                        related_opcode: None,
                        store_target: None,
                    });
                }
            }
        }
        // ArrayPayload.
        if let Instruction::FillArrayDataPayload(data) = instruction {
            let width = usize::from(data.element_width);
            if !matches!(width, 1 | 2 | 4 | 8) || data.data.len() % width != 0 {
                return Err(unsupported());
            }
            for (array_index, element) in data.data.chunks_exact(width).enumerate() {
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(element);
                let shift = 64 - 8 * width as u32;
                let literal = (i64::from_le_bytes(bytes) << shift) >> shift;
                if is_raw_color(literal, argb) {
                    make(&mut groups[ARRAY_PAYLOAD], literal, width as u32 * 8, Some(array_index as u32));
                }
            }
        }

        let registers = instruction.registers_used();
        if let Some((destination, source, shift)) = long_shift(location, &registers) {
            if integer_constants.get(&shift) == Some(&32) {
                if let Some(origin) = wide_constants.get(&source) {
                    if origin.register == source && is_raw_color(origin.value, argb) {
                        groups[COMPOSE_BUILD].push(Occurrence {
                            class: class.to_string(),
                            method: method.to_string(),
                            code_offset: origin.offset,
                            opcode: origin.opcode.clone(),
                            literal: format_literal(origin.value, 64),
                            width_bits: Some(64),
                            array_index: None,
                            related_offset: Some(location.offset),
                            related_opcode: Some(location.name.clone()),
                            store_target: next_wide_store(dex, &located, &block_ids, index, destination),
                        });
                    }
                }
            }
        }

        update_known_registers(location, &registers, &mut integer_constants, &mut wide_constants);
    }
    Ok(())
}

fn basic_block_starts(located: &[Located<'_>], code: &reseam_dex::CodeItem) -> HashSet<u32> {
    let mut starts = HashSet::new();
    if let Some(first) = located.first() {
        starts.insert(first.offset);
    }
    let by_offset: HashMap<u32, &Located<'_>> = located.iter().map(|l| (l.offset, l)).collect();
    for location in located {
        if let Some(delta) = offset_of(location.instruction) {
            let target = (i64::from(location.offset) + i64::from(delta)) as u32;
            starts.insert(target);
            if matches!(location.opcode, 0x2b | 0x2c) {
                let targets: Vec<i32> = match by_offset.get(&target).map(|l| l.instruction) {
                    Some(Instruction::PackedSwitchPayload(data)) => data.targets.clone(),
                    Some(Instruction::SparseSwitchPayload(data)) => {
                        data.keys_and_targets.iter().map(|&(_, target)| target).collect()
                    }
                    _ => Vec::new(),
                };
                for relative in targets {
                    starts.insert((i64::from(location.offset) + i64::from(relative)) as u32);
                }
            }
        }
        let name = location.name.as_str();
        if name.starts_with("IF_")
            || name.starts_with("GOTO")
            || name == "PACKED_SWITCH"
            || name == "SPARSE_SWITCH"
            || name.starts_with("RETURN")
            || name == "THROW"
        {
            starts.insert(location.offset + location.instruction.code_units());
        }
    }
    for item in code.tries() {
        starts.insert(item.start_addr);
        starts.insert(item.start_addr + u32::from(item.insn_count));
        if let Some(handler) = code.catch_handlers().get(item.handler_idx) {
            for catch in &handler.typed_catches {
                starts.insert(catch.addr);
            }
            if let Some(address) = handler.catch_all_addr {
                starts.insert(address);
            }
        }
    }
    starts
}

/// The code offset of an `OffsetInstruction`: branches, switches, and `fill-array-data`.
fn offset_of(instruction: &Instruction) -> Option<i32> {
    match instruction {
        Instruction::PackedSwitch { payload_offset, .. }
        | Instruction::SparseSwitch { payload_offset, .. }
        | Instruction::FillArrayData { payload_offset, .. } => Some(*payload_offset),
        other => other.branch_offset(),
    }
}

/// `longShift`: (destination, source, shift register) of `shl-long` and `shl-long/2addr`.
fn long_shift(location: &Located<'_>, registers: &[u16]) -> Option<(i32, i32, i32)> {
    match (location.opcode, registers) {
        (0xa3, [a, b, c, ..]) => Some((i32::from(*a), i32::from(*b), i32::from(*c))),
        (0xc3, [a, b, ..]) => Some((i32::from(*a), i32::from(*a), i32::from(*b))),
        _ => None,
    }
}

fn update_known_registers(
    location: &Located<'_>,
    registers: &[u16],
    integers: &mut HashMap<i32, i64>,
    wides: &mut HashMap<i32, WideOrigin>,
) {
    let forget = |register: i32, integers: &mut HashMap<i32, i64>, wides: &mut HashMap<i32, WideOrigin>| {
        integers.remove(&register);
        wides.remove(&register);
        wides.remove(&(register - 1));
    };
    let name = location.name.as_str();
    let register_a = registers.first().map(|&r| i32::from(r));
    let has_one = matches!(location.shape, Shape::One | Shape::Two | Shape::Three);

    if name.starts_with("CONST_WIDE") && matches!(location.opcode, 0x16..=0x19) && has_one {
        let register = register_a.unwrap_or(0);
        forget(register, integers, wides);
        forget(register + 1, integers, wides);
        wides.insert(
            register,
            WideOrigin {
                value: location.instruction.literal().unwrap_or(0),
                register,
                offset: location.offset,
                opcode: location.name.clone(),
            },
        );
        return;
    }
    if name.starts_with("CONST") && !name.starts_with("CONST_WIDE") && matches!(location.opcode, 0x12..=0x15) && has_one {
        let register = register_a.unwrap_or(0);
        forget(register, integers, wides);
        integers.insert(register, i64::from(location.instruction.literal().unwrap_or(0) as i32));
        return;
    }

    let has_two = matches!(location.shape, Shape::Two | Shape::Three);
    // Kotlin compares the smali-spelled names (`MOVE/FROM16`) with underscore spellings, so only
    // the plain forms ever match.
    if has_two && name == "MOVE" {
        let (a, b) = (i32::from(registers[0]), i32::from(registers[1]));
        let copied = integers.get(&b).copied();
        forget(a, integers, wides);
        if let Some(copied) = copied {
            integers.insert(a, copied);
        }
        return;
    }
    if has_two && name == "MOVE_WIDE" {
        let (a, b) = (i32::from(registers[0]), i32::from(registers[1]));
        let copied = wides.get(&b).cloned();
        forget(a, integers, wides);
        forget(a + 1, integers, wides);
        if let Some(copied) = copied {
            wides.insert(a, copied);
        }
        return;
    }

    let sets_register = SETS_REGISTER.contains(&location.opcode);
    let sets_wide = SETS_WIDE_REGISTER.contains(&location.opcode);
    if !sets_register && !sets_wide {
        return;
    }
    let Some(destination) = (if has_one { register_a } else { None }) else { return };
    forget(destination, integers, wides);
    if sets_wide {
        forget(destination + 1, integers, wides);
    }
}

fn touches_register(location: &Located<'_>, registers: &[u16], register: i32) -> bool {
    match location.shape {
        Shape::Range | Shape::Five => {
            let mut word = 0usize;
            while let Some(used) = location.instruction.argument_register(word) {
                if i32::from(used) == register {
                    return true;
                }
                word += 1;
            }
            false
        }
        Shape::Three => registers.iter().take(3).any(|&r| i32::from(r) == register),
        Shape::Two => registers.iter().take(2).any(|&r| i32::from(r) == register),
        Shape::One => registers.first().is_some_and(|&r| i32::from(r) == register),
        Shape::None => false,
    }
}

fn next_wide_store(
    dex: &DexFile,
    located: &[Located<'_>],
    block_ids: &[usize],
    shift_index: usize,
    value_register: i32,
) -> Option<String> {
    let block = block_ids[shift_index];
    for index in shift_index + 1..located.len() {
        if block_ids[index] != block {
            return None;
        }
        let location = &located[index];
        let registers = location.instruction.registers_used();
        let stores = match location.opcode {
            0x68 => registers.first().is_some_and(|&r| i32::from(r) == value_register),
            0x5a => registers.first().is_some_and(|&r| i32::from(r) == value_register),
            _ => false,
        };
        if stores {
            let field = location.instruction.field_ref()?;
            let id = dex.field_id(field);
            return Some(format!(
                "{}->{}:{}",
                dex.type_descriptor(id.class),
                dex.strings().get(id.name),
                dex.type_descriptor(id.type_)
            ));
        }
        if touches_register(location, &registers, value_register) || touches_register(location, &registers, value_register + 1) {
            return None;
        }
    }
    None
}

fn is_raw_color(value: i64, argb: i32) -> bool {
    value == i64::from(argb) || value == (i64::from(argb) & UINT32_MASK)
}

fn packed_color(argb: i32) -> i64 {
    (i64::from(argb) & UINT32_MASK) << 32
}

fn color_of_text(text: &str) -> i32 {
    let digits = &text[1..];
    let parsed = u32::from_str_radix(digits, 16).unwrap_or(0);
    if digits.len() == 6 { (0xff00_0000 | parsed) as i32 } else { parsed as i32 }
}

/// `formatLiteral`: the low `width_bits` of the value as `0x` and zero-padded lowercase hex.
fn format_literal(value: i64, width_bits: u32) -> String {
    let digits = (width_bits / 4) as usize;
    let encoded = format!("{:x}", value as u64);
    let padded = format!("{encoded:0>digits$}");
    let start = padded.len().saturating_sub(digits);
    format!("0x{}", &padded[start..])
}
