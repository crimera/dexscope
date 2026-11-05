//! `introspect_data_class`: the labels a data-class formatter (`toString`) writes, and the fields they map to.
//!
//! Ports `IntrospectDataClass.kt` and `dispatchIntrospectDataClass`. Method lookup and instruction
//! decoding come from [`super::disasm`]; this module owns the request validation, the label
//! discovery over `const-string` literals, and the rendering.
//!
//! Field correlation is ported by what the JVM actually does, not by what its source intends. The Kotlin
//! checks `instruction.opcode.name.startsWith("IGET")` (and `"INVOKE"`, `"MOVE"`), but dexlib2's
//! `Opcode.name` is the lowercase smali spelling (`iget-object`), so none of those prefixes ever match.
//! `decodeFieldRead` is always null, `invokeArgumentRegisters` is always empty, and every label ends up
//! unmapped: `fields` is always `[]` and every discovered label is listed in `unmapped_labels`. The
//! correlation, getter lookup and recommendation code is therefore unreachable and has no native
//! counterpart. If the JVM is ever fixed, this port has to grow that code with it.
//!
//! The JVM decodes with its own verification (`INTROSPECTION_FAILED` details); the native decoder's
//! failures name different offsets, so a method the native decoder rejects is answered by the JVM.

use serde_json::json;

use super::disasm::{
    Disassembly, is_valid_class_descriptor, is_valid_method_signature, resolve_class, resolve_method,
    split_method_arguments,
};
use super::opcodes::ReferenceKind;
use crate::server::Ctx;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_METHOD_SIGNATURE: &str = "toString()Ljava/lang/String;";
const MAX_REQUEST_LABELS: usize = 256;
const MAX_INSTRUCTIONS: usize = 10_000;
const MAX_DISCOVERED_LABELS: usize = 256;
const MAX_RAW_LITERAL_LENGTH: usize = 4_096;
const MAX_LABEL_LENGTH: usize = 256;
const MAX_APK_LENGTH: usize = 512;
const MAX_DESCRIPTOR_LENGTH: usize = 1_024;
const MAX_METHOD_SIGNATURE_LENGTH: usize = 2_048;

/// A `LabelCandidate`; only the parts the output depends on.
struct Candidate {
    label: String,
    raw_literal: String,
}

/// `introspect_data_class`.
pub fn introspect_data_class(ctx: &Ctx, args: &Args) -> CommandResult {
    let (class_descriptor, method_signature) =
        split_method_arguments(args, Some(DEFAULT_METHOD_SIGNATURE), &["method_signature", "method"])?;
    let apk = args.required_string(&["apk"])?;
    let labels = args.optional_string_list("labels")?;
    validate(&apk, &class_descriptor, &method_signature, labels.as_deref())?;

    let loaded = ctx.repo.load(&apk)?;
    let class = resolve_class(&loaded, &class_descriptor, &apk)?;
    let dex = loaded.dex(class);
    let entry = resolve_method(dex, class.index, &class_descriptor, &method_signature)?;
    if !entry.has_bytecode() {
        return Err(failure(
            "METHOD_NO_IMPLEMENTATION",
            format!(
                "Method '{method_signature}' in class '{class_descriptor}' has no inspectable bytecode implementation."
            ),
            "Choose a concrete, non-native method with a DEX code item.",
        ));
    }
    let signature = entry.signature(dex);
    let subject = format!("{class_descriptor}->{signature}");

    let disassembly = Disassembly::new(dex, &class_descriptor, &entry, false).map_err(|error| {
        // The JVM's `inspectionFailure` text is not reproduced; the code and status are.
        introspection_failure(&subject, None, &format!("Could not read the instruction stream: {}", error.message))
    })?;
    if disassembly.len() > MAX_INSTRUCTIONS {
        return Err(introspection_failure(
            &subject,
            Some(MAX_INSTRUCTIONS),
            &format!("Instruction stream exceeds the bounded limit of {MAX_INSTRUCTIONS}."),
        ));
    }

    // discoverLabels
    let mut all: Vec<Candidate> = Vec::new();
    for index in 0..disassembly.len() {
        let insn = disassembly.insn(index);
        if !matches!(insn.info.name, "CONST_STRING" | "CONST_STRING_JUMBO") {
            continue;
        }
        let Some(reference) = insn.reference.filter(|reference| reference.kind == ReferenceKind::String) else {
            continue;
        };
        if reference.index as usize >= dex.strings().len() {
            return Err(introspection_failure(
                &subject,
                Some(index),
                &format!("String reference {} is outside the string pool.", reference.index),
            ));
        }
        let units = dex.strings().units(reseam_dex::StringIdx(reference.index));
        let Some(label) = extract_label(&units) else { continue };
        if units.len() > MAX_RAW_LITERAL_LENGTH {
            return Err(introspection_failure(
                &subject,
                Some(index),
                &format!("Recognizable label literal exceeds the bounded output length of {MAX_RAW_LITERAL_LENGTH}."),
            ));
        }
        all.push(Candidate { label, raw_literal: String::from_utf16_lossy(&units) });
    }

    // selectCandidates
    let selected: Vec<&Candidate> = match labels.as_deref().filter(|requested| !requested.is_empty()) {
        None => all.iter().collect(),
        Some(requested) => {
            let hit = |candidate: &Candidate, wanted: &String| candidate.label == *wanted || candidate.raw_literal == *wanted;
            let mut missing: Vec<&String> = Vec::new();
            for wanted in requested {
                if !all.iter().any(|candidate| hit(candidate, wanted)) && !missing.contains(&wanted) {
                    missing.push(wanted);
                }
            }
            if !missing.is_empty() {
                let list = missing.iter().map(|label| label.as_str()).collect::<Vec<_>>().join("', '");
                return Err(failure(
                    "LABEL_NOT_FOUND",
                    format!("Requested label(s) '{list}' were not found in '{subject}'."),
                    "Use labels returned by the formatter's const-string literals or omit labels.",
                ));
            }
            all.iter().filter(|candidate| requested.iter().any(|wanted| hit(candidate, wanted))).collect()
        }
    };
    if all.is_empty() {
        return Err(failure(
            "NO_FIELDS_FOUND",
            format!("No recognizable data-class labels were found in '{subject}'."),
            "Choose a data-class formatter or serializer method containing label string literals.",
        ));
    }
    if selected.len() > MAX_DISCOVERED_LABELS {
        return Err(failure(
            "INTROSPECTION_FAILED",
            format!("The selected labels for '{subject}' exceed the bounded limit of {MAX_DISCOVERED_LABELS}."),
            "Use a narrower formatter method or request a smaller model surface.",
        ));
    }

    // Every label is unmapped (see the module docs); the list keeps first-seen order.
    let mut unmapped: Vec<&str> = Vec::new();
    for candidate in selected {
        if !unmapped.contains(&candidate.label.as_str()) {
            unmapped.push(&candidate.label);
        }
    }

    let structured = json!({
        "class": class_descriptor,
        "method": signature,
        "fields": [],
        "unmapped_labels": unmapped,
    });
    let mut compact = format!("# {class_descriptor}->{signature}");
    if !unmapped.is_empty() {
        compact.push_str("\nunmapped: ");
        compact.push_str(&unmapped.join(", "));
    }
    Ok(DispatchResult::new(structured, compact))
}

fn failure(code: &str, message: impl Into<String>, recovery: &str) -> Failure {
    Failure::new(code, message, recovery)
}

fn invalid(message: &str, recovery: &str) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, recovery)
}

/// `introspectionFailure`: `index` is the instruction index, or `None` for the `-1` of the Kotlin.
fn introspection_failure(subject: &str, index: Option<usize>, detail: &str) -> Failure {
    let at = index.map(|index| format!(" at instruction {index}")).unwrap_or_default();
    failure(
        "INTROSPECTION_FAILED",
        format!("Could not introspect '{subject}'{at}: {detail}"),
        "Replace or re-obtain the APK, then retry introspection.",
    )
}

/// `validateRequest`. Lengths are UTF-16 units, as Kotlin's `String.length`.
fn validate(apk: &str, class: &str, method: &str, labels: Option<&[String]>) -> Result<(), Failure> {
    let length = |text: &str| text.encode_utf16().count();
    if apk.is_empty() {
        return Err(invalid(
            "apk must be a non-empty APK path.",
            "Provide an absolute or relative path to an existing APK/container file.",
        ));
    }
    if length(apk) > MAX_APK_LENGTH {
        return Err(invalid(
            "apk path exceeds the supported length.",
            "Use an explicit APK path within the supported length limit.",
        ));
    }
    if !is_valid_class_descriptor(class) {
        return Err(invalid("class_descriptor must be a valid class descriptor.", "Use a descriptor such as Lcom/example/Model;."));
    }
    if length(class) > MAX_DESCRIPTOR_LENGTH {
        return Err(invalid(
            "class_descriptor exceeds the supported descriptor length.",
            "Use the exact class descriptor returned by search_anchors.",
        ));
    }
    // Unlike inspect_method, a bare method name is not a signature here.
    if length(method) > MAX_METHOD_SIGNATURE_LENGTH || !method.contains('(') || !is_valid_method_signature(method) {
        return Err(invalid(
            "method_signature must use name(parameter-descriptors)return-descriptor format.",
            "Use toString()Ljava/lang/String; or the exact formatter signature returned by search_anchors.",
        ));
    }
    if let Some(labels) = labels {
        for label in labels {
            if label.is_empty() || length(label) > MAX_LABEL_LENGTH {
                return Err(invalid(
                    &format!("labels must contain non-empty strings no longer than {MAX_LABEL_LENGTH} characters."),
                    "Provide semantic labels or omit labels to discover all fields.",
                ));
            }
        }
        if labels.len() > MAX_REQUEST_LABELS {
            return Err(invalid(
                &format!("labels may contain at most {MAX_REQUEST_LABELS} values."),
                "Request a smaller bounded subset of labels.",
            ));
        }
    }
    Ok(())
}

/// `Char.isWhitespace` in Kotlin: `Character.isWhitespace || Character.isSpaceChar`.
fn is_java_whitespace(unit: u16) -> bool {
    matches!(
        unit,
        0x09..=0x0d | 0x1c..=0x20 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000
    )
}

/// `isValidIdentifier`.
fn is_identifier(units: &[u16]) -> bool {
    !units.is_empty()
        && units.iter().all(|unit| {
            matches!(*unit, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f | 0x24)
        })
}

fn index_of(units: &[u16], needle: char, from: usize) -> Option<usize> {
    units.get(from..)?.iter().position(|unit| *unit == needle as u16).map(|position| position + from)
}

fn identifier(units: &[u16]) -> Option<String> {
    is_identifier(units).then(|| String::from_utf16_lossy(units))
}

/// `extractDataClassLabel`.
fn extract_label(literal: &[u16]) -> Option<String> {
    let open = index_of(literal, '(', 0);
    let equals = index_of(literal, '=', 0);
    if let (Some(open), Some(equals)) = (open, equals) {
        if open > 0 && equals > open + 1 && is_identifier(&literal[..open]) {
            if let Some(name) = identifier(&literal[open + 1..equals]) {
                return Some(name);
            }
        }
    }
    if literal.first() == Some(&(b',' as u16)) {
        let mut start = 1;
        while start < literal.len() && is_java_whitespace(literal[start]) {
            start += 1;
        }
        if let Some(delimiter) = index_of(literal, '=', start) {
            if delimiter > start {
                if let Some(name) = identifier(&literal[start..delimiter]) {
                    return Some(name);
                }
            }
        }
    }
    if let Some(equals) = equals {
        if equals > 0 {
            return identifier(&literal[..equals]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(text: &str) -> Option<String> {
        extract_label(&text.encode_utf16().collect::<Vec<_>>())
    }

    #[test]
    fn labels_follow_the_three_literal_shapes() {
        assert_eq!(label("Gaia(accountName="), Some("accountName".into()));
        assert_eq!(label(", end="), Some("end".into()));
        assert_eq!(label(",\u{a0}\t end="), Some("end".into()));
        assert_eq!(label(",nonce="), Some("nonce".into()));
        assert_eq!(label("flag="), Some("flag".into()));
        assert_eq!(label("A_b$1(x_1="), Some("x_1".into()));
    }

    #[test]
    fn non_labels_are_rejected() {
        assert_eq!(label("PerformanceSpan{type="), None);
        assert_eq!(label("=value"), None);
        assert_eq!(label("Name(=x"), None);
        assert_eq!(label("no equals"), None);
        assert_eq!(label(", ="), None);
        assert_eq!(label("a b="), None);
        assert_eq!(label("("), None);
    }

    #[test]
    fn method_signatures_need_parentheses() {
        assert!(validate("/a.apk", "Lp/C;", "toString()Ljava/lang/String;", None).is_ok());
        assert!(validate("/a.apk", "Lp/C;", "toString", None).is_err());
        assert!(validate("/a.apk", "p.C", "toString()V", None).is_err());
    }
}
