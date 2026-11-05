//! `grep_insns`: a scoped regex search over the instruction text `inspect_method` renders.
//!
//! Ports `GrepInstructions.search`. Classes are filtered by descriptor before anything is decoded, and
//! methods are decoded one at a time in sorted order, so a search stops reading the APK as soon as the
//! limit is exceeded. A pattern the Rust `regex` crate rejects is answered by the JVM through
//! `Failure::forward_to_jvm` (it may be valid Java, and Java's syntax error text cannot be reproduced).

use serde_json::{Value, json};

use super::anchor_index::kotlin_trim;
use super::disasm::{class_methods, render_all, utf16_cmp};
use super::inspect_method::compile_pattern;
use crate::server::Ctx;
use crate::server::apk::ClassRef;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_LIMIT: i32 = 100;
const MAX_LIMIT: i32 = 10_000;

fn invalid(message: &str) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, "Correct the grep-insns arguments and retry.")
}

/// `normalizePrefix`: `L`, `;`, and `/` removed from the ends, dots as slashes.
fn normalize_prefix(raw: &str) -> String {
    let trimmed = kotlin_trim(raw);
    let trimmed = trimmed.strip_prefix('L').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix(';').unwrap_or(trimmed);
    trimmed.trim_matches('/').replace('.', "/")
}

/// `isBroadPrefix`: shorter than three characters, or fewer than two path segments.
fn is_broad_prefix(prefix: &str) -> bool {
    if prefix.encode_utf16().count() < 3 {
        return true;
    }
    let segments: Vec<&str> = prefix.split('/').filter(|segment| !segment.is_empty()).collect();
    segments.len() < 2 || (segments.len() == 1 && segments[0].encode_utf16().count() == 1)
}

/// `grep_insns`.
pub fn grep_insns(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let raw_prefix = args.required_string(&["package_prefix", "package"])?;
    let class_filter = args.optional_string(&["class_filter"])?;
    let method_name = args.optional_string(&["method_name"])?;
    let pattern = args.required_string(&["pattern"])?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    let allow_broad = args.boolean("allow_broad", false)?;

    let prefix = normalize_prefix(&raw_prefix);
    if prefix.is_empty() {
        return Err(invalid("--package must provide a non-empty class or package prefix."));
    }
    if !allow_broad && is_broad_prefix(&prefix) {
        return Err(Failure::new(
            "BROAD_PACKAGE_PREFIX",
            format!("Package/class prefix '{raw_prefix}' is too broad for grep-insns."),
            "Use a more specific prefix (for example Lcom/example/) or pass --allow-broad explicitly.",
        ));
    }
    if pattern.is_empty() {
        return Err(invalid("--pattern must be non-empty."));
    }
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid(&format!("--limit must be between 1 and {MAX_LIMIT}.")));
    }
    let matcher = compile_pattern(&pattern).map_err(|mut failure| {
        failure.recovery = "Correct the regular expression and retry.".to_string();
        failure
    })?;

    let loaded = ctx.repo.load(&apk)?;
    let wanted = format!("L{prefix}");
    let filter = class_filter.as_deref().map(str::to_lowercase);
    let mut classes: Vec<(ClassRef, String)> = Vec::new();
    for class in loaded.classes() {
        let dex = loaded.dex(class);
        let descriptor = dex.type_descriptor(dex.classes().header(class.index).class_type);
        if !descriptor.starts_with(&wanted) {
            continue;
        }
        if filter.as_ref().is_some_and(|filter| !descriptor.to_lowercase().contains(filter.as_str())) {
            continue;
        }
        classes.push((class, descriptor.into_owned()));
    }
    classes.sort_by(|left, right| utf16_cmp(&left.1, &right.1));

    let mut matches: Vec<Match> = Vec::with_capacity((limit as usize).min(128));
    let mut truncated = false;
    'classes: for (class, descriptor) in &classes {
        let dex = loaded.dex(*class);
        let mut methods: Vec<(super::disasm::MethodEntry, String)> = Vec::new();
        for entry in class_methods(dex, class.index)? {
            if method_name.as_ref().is_some_and(|name| entry.name(dex) != *name) {
                continue;
            }
            let signature = entry.signature(dex);
            methods.push((entry, signature));
        }
        methods.sort_by(|left, right| utf16_cmp(&left.1, &right.1));
        for (entry, signature) in &methods {
            for (offset, text) in render_all(dex, descriptor, entry)? {
                if !matcher.is_match(&text) {
                    continue;
                }
                if matches.len() == limit as usize {
                    truncated = true;
                    break 'classes;
                }
                matches.push(Match {
                    class: descriptor.clone(),
                    method: signature.clone(),
                    offset,
                    instruction: text,
                });
            }
        }
    }

    let compact = matches
        .iter()
        .map(|found| format!("{}->{} @ 0x{:04x} {}", found.class, found.method, found.offset, found.instruction))
        .collect::<Vec<_>>()
        .join("\n");
    let structured = json!({
        "package": prefix,
        "matches": matches
            .iter()
            .map(|found| json!({
                "class": found.class,
                "method": found.method,
                "offset": found.offset,
                "instruction": found.instruction,
            }))
            .collect::<Vec<Value>>(),
        "limit": limit,
        "truncated": truncated,
    });
    Ok(DispatchResult::new(structured, if compact.is_empty() { "NO_MATCH".to_string() } else { compact }))
}

struct Match {
    class: String,
    method: String,
    offset: u32,
    instruction: String,
}
