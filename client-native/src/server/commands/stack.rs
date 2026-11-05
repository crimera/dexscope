//! `stack`: resolves obfuscated Java stack frames against DEX methods and their debug line tables.
//!
//! Ports `DeobfuscateStackTrace.deobfuscate` and the `stack` arm of `DaemonServer.kt`. Frames are
//! matched by `at pkg.Class.method(Location:line)`; every method of that name is a candidate, and the
//! line is read first as a DEX debug line number and, for `Unknown Source`, as a DEX pc. Instruction
//! text comes from the same rendering `inspect_method` uses. Methods are only decoded when a frame
//! carries a line number, and a debug line table is read straight from the code item.
//!
//! A method the shared decoder rejects fails with the decoder's own `INSPECTION_FAILED`, as the JVM does
//! when a frame reaches an instruction. A truncated debug-info stream is the JVM's uncaught exception:
//! `INTERNAL_ERROR` with text of our own.

use serde_json::{Value, json};

use super::disasm::{Disassembly, MethodEntry, class_methods, internal_error, utf16_cmp};
use super::inspect_method::{self, Request, locate_method};
use crate::server::Ctx;
use crate::server::apk::LoadedApk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const MAX_STACK_TEXT_LENGTH: usize = 16 * 1024;

struct ParsedFrame {
    class_descriptor: String,
    method_name: String,
    location: String,
    line_number: Option<i32>,
}

struct Location {
    code_offset: u32,
    instruction: String,
}

struct Candidate {
    signature: String,
    interpretation: &'static str,
    locations: Vec<Location>,
}

struct Frame {
    original_line: String,
    class_descriptor: String,
    method_name: String,
    location: String,
    line_number: Option<i32>,
    interpretation: &'static str,
    candidates: Vec<Candidate>,
}

/// Java's `\s`.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// The characters `.` does not match in a Java regex (and that `$` may precede).
fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// `FRAME_PATTERN.matchEntire(line)` for `^\s*at\s+(.+?)\(([^()]*)\)\s*$`: the owner-and-method and the
/// location groups.
fn match_frame(line: &str) -> Option<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut pos = 0;
    while pos < chars.len() && is_space(chars[pos]) {
        pos += 1;
    }
    if chars.get(pos) != Some(&'a') || chars.get(pos + 1) != Some(&'t') {
        return None;
    }
    pos += 2;
    let mut spaces = 0;
    while pos + spaces < chars.len() && is_space(chars[pos + spaces]) {
        spaces += 1;
    }
    if spaces == 0 {
        return None;
    }
    let mut end = chars.len();
    while end > pos && is_space(chars[end - 1]) {
        end -= 1;
    }
    if end <= pos || chars[end - 1] != ')' {
        return None;
    }
    let close = end - 1;
    let open = (pos + 1..close).rev().find(|&i| chars[i] == '(')?;
    if chars[open + 1..close].contains(&')') {
        return None;
    }
    // `\s+` is greedy but gives characters back while the lazy group would otherwise be empty.
    for taken in (1..=spaces).rev() {
        let start = pos + taken;
        if open > start && !chars[start..open].iter().any(|c| is_line_terminator(*c)) {
            return Some((chars[start..open].iter().collect(), chars[open + 1..close].iter().collect()));
        }
    }
    None
}

/// `LINE_NUMBER_PATTERN.find(location)` for `:([0-9]+)$`, then `toIntOrNull`. `$` may also match before a
/// final line terminator.
fn line_number_of(location: &str) -> Option<i32> {
    let mut text = location;
    if !text.ends_with(|c: char| c.is_ascii_digit()) {
        text = text.strip_suffix("\r\n").or_else(|| text.strip_suffix(is_line_terminator))?;
    }
    let digits = text.len() - text.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 || !text[..text.len() - digits].ends_with(':') {
        return None;
    }
    text[text.len() - digits..].parse::<i32>().ok()
}

fn parse_frame(line: &str) -> Option<ParsedFrame> {
    let (owner_and_method, location) = match_frame(line)?;
    let chars: Vec<char> = owner_and_method.chars().collect();
    let separator = chars.iter().rposition(|c| *c == '.')?;
    if separator == 0 || separator + 1 == chars.len() {
        return None;
    }
    let class_name: String = chars[..separator].iter().collect();
    let method_name: String = chars[separator + 1..].iter().collect();
    let line_number = line_number_of(&location);
    Some(ParsedFrame {
        class_descriptor: format!("L{};", class_name.replace('.', "/")),
        method_name,
        location,
        line_number,
    })
}

struct LineEvent {
    address: i32,
    line: i32,
}

struct DebugReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl DebugReader<'_> {
    fn byte(&mut self) -> Result<u8, Failure> {
        let value = *self.buf.get(self.pos).ok_or_else(|| internal_error("the debug info stream is truncated"))?;
        self.pos += 1;
        Ok(value)
    }

    fn uleb(&mut self) -> Result<u32, Failure> {
        let mut result = 0u32;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            if shift < 32 {
                result |= u32::from(byte & 0x7f) << shift;
            }
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 35 {
                return Err(internal_error("a LEB128 value in the debug info stream is too long"));
            }
        }
    }

    fn sleb(&mut self) -> Result<i32, Failure> {
        let mut result = 0i64;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            result |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result as i32);
            }
            if shift > 35 {
                return Err(internal_error("a LEB128 value in the debug info stream is too long"));
            }
        }
    }
}

/// The `LineNumber` events of a method's debug info, sorted by code address like Kotlin's `sortedBy`.
fn line_events(buf: &[u8], code_off: u32) -> Result<Vec<LineEvent>, Failure> {
    let header = code_off as usize + 8;
    let field = buf.get(header..header + 4).ok_or_else(|| internal_error("the code item is truncated"))?;
    let debug_off = u32::from_le_bytes([field[0], field[1], field[2], field[3]]) as usize;
    if debug_off == 0 {
        return Ok(Vec::new());
    }
    let mut reader = DebugReader { buf, pos: debug_off };
    let mut line = reader.uleb()? as i32;
    let parameters = reader.uleb()?;
    for _ in 0..parameters {
        reader.uleb()?;
    }
    let mut address = 0i32;
    let mut events = Vec::new();
    loop {
        match reader.byte()? {
            0x00 => break,
            0x01 => address = address.wrapping_add(reader.uleb()? as i32),
            0x02 => line = line.wrapping_add(reader.sleb()?),
            0x03 => {
                reader.uleb()?;
                reader.uleb()?;
                reader.uleb()?;
            }
            0x04 => {
                for _ in 0..4 {
                    reader.uleb()?;
                }
                reader.uleb()?;
            }
            0x05 | 0x06 | 0x09 => {
                reader.uleb()?;
            }
            0x07 | 0x08 => {}
            opcode => {
                let adjusted = i32::from(opcode) - 0x0a;
                address = address.wrapping_add(adjusted / 15);
                line = line.wrapping_add(adjusted % 15 - 4);
                events.push(LineEvent { address, line });
            }
        }
    }
    events.sort_by_key(|event| event.address);
    Ok(events)
}

/// One method as a frame candidate: where it lives and how `findLineLocations` sees it.
struct Method<'a> {
    dex: &'a reseam_dex::DexFile,
    entry: MethodEntry,
    full_signature: String,
}

struct Resolver<'a> {
    loaded: &'a LoadedApk,
    apk: &'a str,
}

impl Resolver<'_> {
    /// `InspectMethod.inspect(around_offset = offset, limit = 1)`'s single instruction text, or the
    /// failure that call would raise.
    fn instruction_at(
        &self,
        class_descriptor: &str,
        method: &Method<'_>,
        own: &Disassembly<'_>,
        index: usize,
    ) -> Result<Location, Failure> {
        let signature = method.entry.signature(method.dex);
        let request = Request {
            class_descriptor: class_descriptor.to_string(),
            method_signature: signature.clone(),
            around_offset: Some(own.insn(index).offset as i32),
            limit: Some(1),
            cursor: None,
            pattern: None,
            context_lines: inspect_method::DEFAULT_CONTEXT_LINES,
            all: false,
            enum_cases: false,
        };
        inspect_method::validate(&request)?;
        let (dex, entry) = locate_method(self.loaded, self.apk, class_descriptor, &signature)?;
        let offset = own.insn(index).offset;
        if entry.method == method.entry.method && std::ptr::eq(dex, method.dex) {
            return Ok(Location { code_offset: offset, instruction: own.text(index, true)? });
        }
        let located = Disassembly::new(dex, class_descriptor, &entry, false)?;
        let position = (0..located.len()).find(|i| located.insn(*i).offset == offset).ok_or_else(|| internal_error("the method has no instruction at the requested code offset"))?;
        Ok(Location { code_offset: offset, instruction: located.text(position, true)? })
    }
}

fn resolve_frame(resolver: &Resolver<'_>, parsed: &ParsedFrame, original_line: &str) -> Result<Frame, Failure> {
    let mut methods: Vec<Method<'_>> = Vec::new();
    for class in resolver.loaded.find_classes(&parsed.class_descriptor) {
        let dex = resolver.loaded.dex(*class);
        for entry in class_methods(dex, class.index)? {
            if entry.name(dex) != parsed.method_name {
                continue;
            }
            let full_signature = format!("{}->{}", parsed.class_descriptor, entry.signature(dex));
            if methods.iter().any(|known| known.full_signature == full_signature) {
                continue;
            }
            methods.push(Method { dex, entry, full_signature });
        }
    }
    methods.sort_by(|left, right| utf16_cmp(&left.full_signature, &right.full_signature));

    let unknown_source = parsed.location.to_lowercase().starts_with("unknown source");
    let mut candidates = Vec::with_capacity(methods.len());
    for method in &methods {
        let mut locations: Vec<Location> = Vec::new();
        let mut interpretation = "no_line_number";
        if let Some(line) = parsed.line_number {
            let mut decoded: Option<Disassembly<'_>> = None;
            if method.entry.code_off != 0 {
                let buf = method.dex.raw_buffer().ok_or_else(|| internal_error("the DEX has no backing buffer"))?;
                let events = line_events(buf, method.entry.code_off)?;
                if !events.is_empty() {
                    let own = Disassembly::new(method.dex, &parsed.class_descriptor, &method.entry, false)?;
                    let mut next_event = 0;
                    let mut active: Option<i32> = None;
                    for index in 0..own.len() {
                        let offset = i64::from(own.insn(index).offset);
                        while next_event < events.len() && i64::from(events[next_event].address) <= offset {
                            active = Some(events[next_event].line);
                            next_event += 1;
                        }
                        if active == Some(line) {
                            locations.push(resolver.instruction_at(&parsed.class_descriptor, method, &own, index)?);
                        }
                    }
                    decoded = Some(own);
                }
            }
            if locations.is_empty() && unknown_source && method.entry.code_off != 0 {
                let own = match decoded {
                    Some(own) => own,
                    None => Disassembly::new(method.dex, &parsed.class_descriptor, &method.entry, false)?,
                };
                if let Some(index) = (0..own.len()).find(|i| i64::from(own.insn(*i).offset) == i64::from(line)) {
                    locations.push(resolver.instruction_at(&parsed.class_descriptor, method, &own, index)?);
                    interpretation = "dex_pc";
                } else {
                    interpretation = "unresolved_source_position";
                }
            } else if !locations.is_empty() {
                interpretation = "dex_debug_line_number";
            } else {
                interpretation = "unresolved_source_position";
            }
        }
        candidates.push(Candidate { signature: method.full_signature.clone(), interpretation, locations });
    }

    let mut interpretations: Vec<&'static str> = Vec::new();
    for candidate in &candidates {
        if !interpretations.contains(&candidate.interpretation) {
            interpretations.push(candidate.interpretation);
        }
    }
    let interpretation = match interpretations.len() {
        0 => "unresolved_method",
        1 => interpretations[0],
        _ => "mixed_line_and_pc",
    };
    Ok(Frame {
        original_line: original_line.to_string(),
        class_descriptor: parsed.class_descriptor.clone(),
        method_name: parsed.method_name.clone(),
        location: parsed.location.clone(),
        line_number: parsed.line_number,
        interpretation,
        candidates,
    })
}

fn render_frame(frame: &Frame, out: &mut Vec<String>) {
    out.push(frame.original_line.clone());
    if frame.candidates.is_empty() {
        out.push(format!("  -> no method named {} found in {}", frame.method_name, frame.class_descriptor));
        return;
    }
    if frame.candidates.len() > 1 {
        out.push(format!("  -> ambiguous: {} candidate methods", frame.candidates.len()));
    }
    for candidate in &frame.candidates {
        out.push(format!("  -> {}", candidate.signature));
        let Some(line_number) = frame.line_number else {
            out.push(format!("     {}: no source line number to map", frame.location));
            continue;
        };
        match candidate.interpretation {
            "dex_debug_line_number" => {
                for location in &candidate.locations {
                    out.push(format!(
                        "     {} interpreted as a DEX debug line number -> {}",
                        frame.location, location.instruction
                    ));
                }
            }
            "dex_pc" => {
                for location in &candidate.locations {
                    out.push(format!(
                        "     {} interpreted as DEX pc {line_number} (code units) -> {}",
                        frame.location, location.instruction
                    ));
                }
            }
            _ => out.push(format!("     {} matched neither a DEX debug line nor an instruction pc", frame.location)),
        }
    }
}

fn frame_json(frame: &Frame) -> Value {
    json!({
        "line": frame.original_line,
        "class": frame.class_descriptor,
        "method": frame.method_name,
        "location": frame.location,
        "line_number": frame.line_number,
        "interpretation": frame.interpretation,
        "ambiguous": frame.candidates.len() > 1,
        "candidates": frame
            .candidates
            .iter()
            .map(|candidate| {
                json!({
                    "signature": candidate.signature,
                    "interpretation": candidate.interpretation,
                    "locations": candidate
                        .locations
                        .iter()
                        .map(|location| json!({"code_offset": location.code_offset, "instruction": location.instruction}))
                        .collect::<Vec<Value>>(),
                })
            })
            .collect::<Vec<Value>>(),
    })
}

/// `stack`.
pub fn stack(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let text = args.required_string(&["stack_trace", "text"])?;
    if text.encode_utf16().count() > MAX_STACK_TEXT_LENGTH {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("stack trace exceeds {MAX_STACK_TEXT_LENGTH} characters."),
            "Provide a smaller stack trace or split it into multiple requests.",
        ));
    }

    let loaded = ctx.repo.load(&apk)?;
    let resolver = Resolver { loaded: &loaded, apk: &apk };
    let mut frames: Vec<Frame> = Vec::new();
    let mut output: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let Some(parsed) = parse_frame(line) else {
            output.push(line.to_string());
            continue;
        };
        let frame = resolve_frame(&resolver, &parsed, line)?;
        render_frame(&frame, &mut output);
        frames.push(frame);
    }
    let output = output.join("\n");
    let structured = json!({
        "apk": apk,
        "frame_count": frames.len(),
        "frames": frames.iter().map(frame_json).collect::<Vec<Value>>(),
        "output": output,
    });
    Ok(DispatchResult::new(structured, output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_frames_like_the_java_pattern() {
        let frame = parse_frame("\tat com.a.B.run(SourceFile:12)").unwrap();
        assert_eq!(frame.class_descriptor, "Lcom/a/B;");
        assert_eq!(frame.method_name, "run");
        assert_eq!(frame.location, "SourceFile:12");
        assert_eq!(frame.line_number, Some(12));
        assert_eq!(parse_frame("  at a.b.<init>(Unknown Source)\r").unwrap().line_number, None);
        assert!(parse_frame("at nodot(Foo.java:1)").is_none());
        // The lazy owner group may itself contain a "(".
        assert_eq!(parse_frame("at a.b(x(y)").unwrap().method_name, "b(x");
        assert!(parse_frame("at a.b(x)y)").is_none());
        assert!(parse_frame("Caused by: x").is_none());
        assert!(parse_frame("at a.b.c(Foo.java:1) trailing").is_none());
        assert_eq!(parse_frame("at a.b.c(Foo:99999999999)").unwrap().line_number, None);
        assert_eq!(parse_frame("at a.b.c(Foo.java:7\r)").unwrap().line_number, Some(7));
    }

    #[test]
    fn decodes_line_events() {
        // line_start 10, no parameters, special opcode 0x4b (adjusted 65: pc +4, line +1), end.
        let mut buf = vec![0u8; 16];
        buf[8..12].copy_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&[10, 0, 0x4b, 0]);
        let events = line_events(&buf, 0).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].address, events[0].line), (4, 11));
    }
}
