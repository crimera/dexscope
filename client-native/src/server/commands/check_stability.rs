//! Native `check_anchor_stability`, ported from `CheckAnchorStability.kt` and
//! `dispatchCheckAnchorStability`.
//!
//! This command reads its own `apks` list, so it is registered through `lookup_whole`
//! and not wrapped in `dispatch_for_apks`. Each APK is searched in turn. A load or
//! parse failure ends the request, as it does on the Kotlin side.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use super::anchor_index::{self, Kind, Target};
use crate::server::Ctx;
use crate::server::apk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const MAX_APKS: usize = 10;
const MAX_AMBIGUOUS_TARGETS: usize = 3;
const MAX_DIAGNOSTIC_VALUE_LENGTH: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApkStatus {
    Stable,
    NotFound,
    Ambiguous,
}

impl ApkStatus {
    fn name(self) -> &'static str {
        match self {
            Self::Stable => "STABLE",
            Self::NotFound => "NOT_FOUND",
            Self::Ambiguous => "AMBIGUOUS",
        }
    }
}

#[derive(Clone, Copy)]
enum Stability {
    Identical,
    Shifted,
    Divergent,
    NA,
}

impl Stability {
    fn name(self) -> &'static str {
        match self {
            Self::Identical => "IDENTICAL",
            Self::Shifted => "SHIFTED",
            Self::Divergent => "DIVERGENT",
            Self::NA => "N_A",
        }
    }
}

/// One APK's outcome: `apkResultMap` in `CheckAnchorStability.kt`.
struct ApkResult {
    apk: String,
    status: ApkStatus,
    match_count: usize,
    target: Option<Target>,
    ambiguous_targets: Option<Vec<Target>>,
    /// The reason and recovery of a `NOT_FOUND` or `AMBIGUOUS` APK.
    diagnostics: Option<(String, String)>,
}

pub fn check_anchor_stability(ctx: &Ctx, args: &Args) -> CommandResult {
    // Argument order follows `dispatchCheckAnchorStability`: apks, kind, anchor, package_filter.
    let apks = requested_apks(args)?;
    let kind = parse_kind(&args.required_string(&["kind"])?)?;
    let anchor = args.required_string(&["anchor", "query"])?;
    let package_filter = args.optional_string(&["package_filter"])?;
    validate(&apks)?;
    let package = normalize_package_filter(package_filter.as_deref())?;
    let diagnostic_anchor = diagnostic_value(&anchor);

    let mut results = Vec::with_capacity(apks.len());
    for apk in &apks {
        {
            let loaded = ctx.repo.load(apk)?;
            let matches = anchor_index::search(&loaded, kind, &anchor, package.as_deref())?;
            let (distinct, targets) = matches.distinct_targets(MAX_AMBIGUOUS_TARGETS);
            results.push(apk_result(apk, distinct, targets, &diagnostic_anchor, package_filter.as_deref()));
        }
        // Multi-APK requests release each APK before the next, as `dispatchCheckAnchorStability` does.
        if apks.len() > 1 {
            ctx.repo.clear();
        }
    }

    let stable_targets: Vec<&Target> = results
        .iter()
        .filter(|result| result.status == ApkStatus::Stable)
        .filter_map(|result| result.target.as_ref())
        .collect();
    let stable_count = results.iter().filter(|result| result.status == ApkStatus::Stable).count();
    let matched_count = results.iter().filter(|result| result.status != ApkStatus::NotFound).count();
    let overall = overall_status(&results);
    let class_stability =
        determine_stability(&stable_targets, |t| t.class_descriptor.as_str(), |t| t.method_signature.as_str());
    let method_stability =
        determine_stability(&stable_targets, |t| t.method_signature.as_str(), |t| t.class_descriptor.as_str());

    let mut structured = Map::new();
    structured.insert("overall_status".into(), json!(overall));
    structured.insert("total_apks".into(), json!(apks.len()));
    structured.insert("stable_apks".into(), json!(stable_count));
    structured.insert("matched_apks".into(), json!(matched_count));
    structured.insert("class_stability".into(), json!(class_stability.name()));
    structured.insert("method_stability".into(), json!(method_stability.name()));
    structured.insert("results".into(), Value::Array(results.iter().map(result_json).collect()));

    let mut lines = vec![format!(
        "overall_status={overall} total_apks={} stable_apks={stable_count} matched_apks={matched_count} class_stability={} method_stability={}",
        apks.len(),
        class_stability.name(),
        method_stability.name(),
    )];
    for result in &results {
        let mut line = format!("{} {}", result.apk, result.status.name());
        if let Some(target) = &result.target {
            line.push_str(" target=");
            line.push_str(&target_text(target));
        }
        line.push_str(&format!(" matches={}", result.match_count));
        lines.push(line);
    }
    Ok(DispatchResult::new(Value::Object(structured), lines.join("\n")))
}

/// `apks` if given (each normalized), else the single `apk`. An empty list falls back to `apk`.
fn requested_apks(args: &Args) -> Result<Vec<String>, Failure> {
    let listed = args.string_list("apks")?;
    if listed.is_empty() {
        return Ok(vec![apk::normalize(&args.required_string(&["apk"])?)?]);
    }
    listed.iter().map(|apk| apk::normalize(apk)).collect()
}

/// `CheckAnchorStability.validateRequest`: the count, then duplicates after normalization.
fn validate(apks: &[String]) -> Result<(), Failure> {
    if apks.len() > MAX_APKS {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("apks contains {} APKs, exceeding the maximum of {MAX_APKS}.", apks.len()),
            format!("Provide at most {MAX_APKS} APK paths in one request."),
        ));
    }
    // The first path, in order of appearance, that occurs more than once.
    if let Some(duplicate) = apks.iter().find(|apk| apks.iter().filter(|other| other == apk).count() > 1) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("apks contains duplicate path '{}'.", diagnostic_value(duplicate)),
            "Provide each APK path only once after normalization.",
        ));
    }
    Ok(())
}

/// `normalizePackageFilter`: drops a leading `L` and trailing slashes, and rejects an empty prefix.
fn normalize_package_filter(filter: Option<&str>) -> Result<Option<String>, Failure> {
    let Some(filter) = filter else {
        return Ok(None);
    };
    let normalized = anchor_index::strip_package_l(filter).trim_end_matches('/');
    if anchor_index::kotlin_trim(normalized).is_empty() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "package_filter must identify a non-empty package prefix.",
            "Omit package_filter or provide a package such as com/example/.",
        ));
    }
    Ok(Some(normalized.to_string()))
}

/// `CheckAnchorStability.Kind.parse`. Unlike `search_anchors`, it does not accept `id`.
fn parse_kind(raw: &str) -> Result<Kind, Failure> {
    match raw.to_uppercase().as_str() {
        "STRING" => Ok(Kind::String),
        "TYPE" => Ok(Kind::Type),
        "METHOD" => Ok(Kind::Method),
        "INTEGER" | "RESOURCE_ID" => Ok(Kind::Integer),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("kind '{raw}' is invalid."),
            "Use STRING, TYPE, METHOD, INTEGER, or resource_id.",
        )),
    }
}

/// `apkResultMap` inputs for one APK, from its distinct (class, method) targets.
fn apk_result(
    apk: &str,
    distinct: usize,
    targets: Vec<Target>,
    diagnostic_anchor: &str,
    package_filter: Option<&str>,
) -> ApkResult {
    match distinct {
        0 => {
            let recovery = match package_filter {
                Some(filter) => format!(
                    "Anchor was not found within package_filter '{}'. Try omitting package_filter to search all packages.",
                    diagnostic_value(filter)
                ),
                None => "Verify the anchor for this APK version, or resolve the current resource ID with resolve_resource if this is an integer/resource anchor.".to_string(),
            };
            ApkResult {
                apk: apk.to_string(),
                status: ApkStatus::NotFound,
                match_count: 0,
                target: None,
                ambiguous_targets: None,
                diagnostics: Some((format!("Anchor '{diagnostic_anchor}' was not found in APK '{apk}'."), recovery)),
            }
        }
        1 => ApkResult {
            apk: apk.to_string(),
            status: ApkStatus::Stable,
            match_count: 1,
            target: targets.into_iter().next(),
            ambiguous_targets: None,
            diagnostics: None,
        },
        count => ApkResult {
            apk: apk.to_string(),
            status: ApkStatus::Ambiguous,
            match_count: count,
            target: None,
            ambiguous_targets: Some(targets),
            diagnostics: Some((
                format!(
                    "Anchor '{diagnostic_anchor}' matches {count} distinct methods in APK '{apk}', violating 1:1 cardinality."
                ),
                "Narrow the search with package_filter or use a more specific anchor and fingerprint filters.".to_string(),
            )),
        },
    }
}

/// `overallStatus` in `CheckAnchorStability.check`.
fn overall_status(results: &[ApkResult]) -> &'static str {
    let all = |status: ApkStatus| results.iter().all(|result| result.status == status);
    if all(ApkStatus::Stable) {
        "ALL_STABLE"
    } else if all(ApkStatus::NotFound) {
        "NOT_FOUND"
    } else if results.iter().any(|result| result.status == ApkStatus::Ambiguous) {
        "AMBIGUOUS"
    } else {
        "PARTIAL_MATCH"
    }
}

/// `determineStability`: whether one coordinate is shared, and whether the companion is.
fn determine_stability<'a>(
    targets: &[&'a Target],
    coordinate: impl Fn(&'a Target) -> &'a str,
    companion: impl Fn(&'a Target) -> &'a str,
) -> Stability {
    if targets.len() < 2 {
        return Stability::NA;
    }
    let distinct: HashSet<&str> = targets.iter().map(|t| coordinate(*t)).collect();
    if distinct.len() == 1 {
        return Stability::Identical;
    }
    let distinct_companion: HashSet<&str> = targets.iter().map(|t| companion(*t)).collect();
    if distinct_companion.len() == 1 { Stability::Shifted } else { Stability::Divergent }
}

fn target_json(target: &Target) -> Value {
    json!({
        "class_descriptor": target.class_descriptor,
        "method_signature": target.method_signature,
        "code_offset": target.code_offset,
        "opcode": target.opcode,
    })
}

/// `Map.toString()` of a target, as the compact result shows it.
fn target_text(target: &Target) -> String {
    format!(
        "{{class_descriptor={}, method_signature={}, code_offset={}, opcode={}}}",
        target.class_descriptor, target.method_signature, target.code_offset, target.opcode
    )
}

fn result_json(result: &ApkResult) -> Value {
    let mut object = Map::new();
    object.insert("apk".into(), json!(result.apk));
    object.insert("status".into(), json!(result.status.name()));
    object.insert("match_count".into(), json!(result.match_count));
    object.insert("target".into(), result.target.as_ref().map_or(Value::Null, target_json));
    object.insert(
        "ambiguous_targets".into(),
        result.ambiguous_targets.as_ref().map_or(Value::Null, |targets| {
            Value::Array(targets.iter().map(target_json).collect())
        }),
    );
    object.insert(
        "diagnostics".into(),
        result.diagnostics.as_ref().map_or(Value::Null, |(reason, recovery)| {
            json!({"reason": reason, "recovery": recovery})
        }),
    );
    Value::Object(object)
}

/// `diagnosticValue`: at most 256 UTF-16 units, then an ellipsis when cut.
fn diagnostic_value(value: &str) -> String {
    if value.encode_utf16().count() <= MAX_DIAGNOSTIC_VALUE_LENGTH {
        return value.to_string();
    }
    let mut units = 0;
    let mut out = String::new();
    for c in value.chars() {
        let width = c.len_utf16();
        if units + width > MAX_DIAGNOSTIC_VALUE_LENGTH {
            break;
        }
        units += width;
        out.push(c);
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_follow_check_parse_not_search_parse() {
        assert_eq!(parse_kind("resource_id").ok(), Some(Kind::Integer));
        assert_eq!(parse_kind("Method").ok(), Some(Kind::Method));
        let error = parse_kind("id").err().unwrap();
        assert_eq!(error.message, "kind 'id' is invalid.");
    }

    #[test]
    fn package_filter_drops_l_and_trailing_slashes() {
        assert_eq!(normalize_package_filter(Some("Lcom/example//")).unwrap().as_deref(), Some("com/example"));
        assert_eq!(normalize_package_filter(None).unwrap(), None);
        for blank in ["L", "/", "L/"] {
            assert_eq!(normalize_package_filter(Some(blank)).err().unwrap().code, "INVALID_ARGUMENT", "{blank}");
        }
    }

    #[test]
    fn duplicates_are_reported_at_first_appearance() {
        let apks = ["/a.apk", "/b.apk", "/a.apk", "/b.apk"].map(String::from);
        let error = validate(&apks).err().unwrap();
        assert_eq!(error.message, "apks contains duplicate path '/a.apk'.");
        let too_many: Vec<String> = (0..11).map(|i| format!("/{i}.apk")).collect();
        assert!(validate(&too_many).err().unwrap().message.starts_with("apks contains 11 APKs"));
    }

    #[test]
    fn stability_needs_two_stable_targets() {
        let target = |class: &str, method: &str| Target {
            class_descriptor: class.into(),
            method_signature: method.into(),
            code_offset: 0,
            opcode: "CONST_STRING",
        };
        let a = target("Lfoo;", "bar()V");
        let b = target("Lfoo;", "baz()V");
        let c = target("Lqux;", "baz()V");
        assert_eq!(determine_stability(&[&a], |t| t.class_descriptor.as_str(), |t| t.method_signature.as_str()).name(), "N_A");
        assert_eq!(determine_stability(&[&a, &a], |t| t.class_descriptor.as_str(), |t| t.method_signature.as_str()).name(), "IDENTICAL");
        assert_eq!(determine_stability(&[&a, &b], |t| t.class_descriptor.as_str(), |t| t.method_signature.as_str()).name(), "IDENTICAL");
        assert_eq!(determine_stability(&[&a, &b], |t| t.method_signature.as_str(), |t| t.class_descriptor.as_str()).name(), "SHIFTED");
        assert_eq!(determine_stability(&[&a, &c], |t| t.class_descriptor.as_str(), |t| t.method_signature.as_str()).name(), "DIVERGENT");
    }

    #[test]
    fn diagnostic_values_are_cut_at_256_units() {
        let long = "a".repeat(300);
        let cut = diagnostic_value(&long);
        assert_eq!(cut.chars().count(), 257);
        assert!(cut.ends_with('…'));
        assert_eq!(diagnostic_value("short"), "short");
    }
}
