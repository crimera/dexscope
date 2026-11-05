//! `verify_hook`: checks a patched method for expected rendered instructions.
//!
//! Ports `VerifyHook.verify` and the `verify_hook` arm of `DaemonServer.kt`. The method is rendered
//! the way `inspect_method --all` does and each `--expect` regex is tried against every instruction
//! text. Instructions are matched as they are rendered, so only the hits are kept in memory. A pattern
//! the `regex_compat` engines reject is `INVALID_ARGUMENT`, as for Java's `PatternSyntaxException`; the
//! syntax error text is ours, not Java's.

use super::regex_compat::CompatRegex as Regex;
use serde_json::{Value, json};

use super::disasm::{Disassembly, split_method_arguments};
use super::inspect_method::{self, Request, locate_method};
use crate::server::Ctx;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

fn invalid(message: &str) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, "Correct the verify-hook arguments and retry.")
}

struct Hit {
    index: usize,
    instruction: String,
}

struct Expectation {
    pattern: String,
    hits: Vec<Hit>,
}

/// `verify_hook`.
pub fn verify_hook(ctx: &Ctx, args: &Args) -> CommandResult {
    let (class_descriptor, method_signature) = split_method_arguments(args, None, &["method_signature", "method"])?;
    let apk = args.required_string(&["apk"])?;
    let expectations = args.string_list("expect")?;
    let at_index = args.optional_int("at_index")?;

    if expectations.is_empty() {
        return Err(invalid("At least one --expect pattern is required."));
    }
    if expectations.iter().any(String::is_empty) {
        return Err(invalid("--expect patterns must not be empty."));
    }
    if at_index.is_some_and(|index| index < 0) {
        return Err(invalid("at_index must be non-negative."));
    }
    let mut compiled = Vec::with_capacity(expectations.len());
    for pattern in &expectations {
        compiled.push(Regex::new(pattern, false).map_err(|message| {
            let detail = java_syntax_message(pattern).unwrap_or(message);
            invalid(&format!("--expect '{pattern}' is not a valid regular expression: {detail}"))
        })?);
    }

    let request = Request {
        class_descriptor,
        method_signature,
        around_offset: None,
        limit: None,
        cursor: None,
        pattern: None,
        context_lines: inspect_method::DEFAULT_CONTEXT_LINES,
        all: true,
        enum_cases: false,
    };
    inspect_method::validate(&request)?;

    let loaded = ctx.repo.load(&apk)?;
    let (dex, entry) = locate_method(&loaded, &apk, &request.class_descriptor, &request.method_signature)?;
    let disassembly = Disassembly::new(dex, &request.class_descriptor, &entry, true)?;

    let mut results: Vec<Expectation> =
        expectations.into_iter().map(|pattern| Expectation { pattern, hits: Vec::new() }).collect();
    for index in 0..disassembly.len() {
        if at_index.is_some_and(|wanted| i64::from(wanted) != index as i64) {
            continue;
        }
        let text = disassembly.text(index, false)?;
        for (result, regex) in results.iter_mut().zip(&compiled) {
            if regex.is_match(&text) {
                result.hits.push(Hit { index, instruction: text.clone() });
            }
        }
    }

    let class = request.class_descriptor.as_str();
    let signature = disassembly.signature();
    let passed = results.iter().all(|result| !result.hits.is_empty());
    let status = if passed { "PASS" } else { "FAIL" };

    let mut compact = format!("{status} {class}->{signature}");
    for result in &results {
        compact.push_str(&format!("\n  expect /{}/: ", result.pattern));
        if result.hits.is_empty() {
            compact.push_str("NO MATCH");
        } else {
            compact.push_str(&format!("{} match(es)", result.hits.len()));
        }
        for hit in &result.hits {
            compact.push_str(&format!("\n    [{}] {}", hit.index, hit.instruction));
        }
    }

    let structured = json!({
        "class": class,
        "method": format!("{class}->{signature}"),
        "status": status,
        "passed": passed,
        "at_index": at_index,
        "expectations": results
            .iter()
            .map(|result| {
                json!({
                    "pattern": result.pattern,
                    "matched": !result.hits.is_empty(),
                    "matches": result
                        .hits
                        .iter()
                        .map(|hit| json!({"index": hit.index, "instruction": hit.instruction}))
                        .collect::<Vec<Value>>(),
                })
            })
            .collect::<Vec<Value>>(),
    });
    Ok(DispatchResult::new(structured, compact))
}

/// Java's `PatternSyntaxException.getMessage` for the syntax errors a pattern most often has: an unclosed
/// group or character class, an unmatched `)`, and a dangling `*`, `+` or `?`. Any other error keeps the
/// message of our own engine, since Java's wording for it is not reproduced.
fn java_syntax_message(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let length = chars.len();
    let (description, index): (String, isize) = 'scan: {
        let (mut depth, mut in_class, mut at) = (0usize, false, 0usize);
        while at < length {
            let c = chars[at];
            if c == '\\' {
                at += 2;
                continue;
            }
            if in_class {
                in_class = c != ']';
            } else {
                match c {
                    '[' => in_class = true,
                    '(' => depth += 1,
                    ')' if depth == 0 => break 'scan ("Unmatched closing ')'".to_string(), at as isize - 1),
                    ')' => depth -= 1,
                    '*' | '+' | '?' if at == 0 || chars[at - 1] == '|' || (chars[at - 1] == '(' && c != '?') => {
                        break 'scan (format!("Dangling meta character '{c}'"), at as isize);
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        if in_class {
            break 'scan ("Unclosed character class".to_string(), length as isize - 1);
        }
        if depth > 0 {
            break 'scan ("Unclosed group".to_string(), length as isize);
        }
        return None;
    };
    let mut message = description;
    if index >= 0 {
        message.push_str(&format!(" near index {index}"));
    }
    message.push('\n');
    message.push_str(pattern);
    if index >= 0 && (index as usize) < length {
        message.push('\n');
        message.push_str(&" ".repeat(index as usize));
        message.push('^');
    }
    Some(message)
}

#[cfg(test)]
mod java_message_tests {
    use super::java_syntax_message;

    #[test]
    fn mirrors_java_pattern_syntax_exception_text() {
        assert_eq!(java_syntax_message("(").as_deref(), Some("Unclosed group near index 1\n("));
        assert_eq!(java_syntax_message("[ab").as_deref(), Some("Unclosed character class near index 2\n[ab\n  ^"));
        assert_eq!(java_syntax_message("a)").as_deref(), Some("Unmatched closing ')' near index 0\na)\n^"));
        assert_eq!(java_syntax_message("*a").as_deref(), Some("Dangling meta character '*' near index 0\n*a\n^"));
        assert_eq!(java_syntax_message("a(b)"), None);
    }
}
