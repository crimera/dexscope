//! Native `search_anchors`, ported from `SearchAnchors.kt` and `dispatchSearchAnchors`.
//!
//! The matches come from `anchor_index::search`, in the in-memory `AnchorIndex` order. The
//! cursor counts matches in that order, as `SearchAnchors.searchInMemory` does. `search_page` and
//! `render` are shared with `find_references` for `kind=string`.

use serde_json::{Map, Value, json};

use super::anchor_index::{self, Kind, Match};
use crate::server::Ctx;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, compact_no_matches};

pub(crate) const DEFAULT_LIMIT: i32 = 25;
const MAX_LIMIT: i32 = 100;

pub fn search_anchors(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let kind = anchor_kind(args)?;
    let anchor = anchor_value(args, kind)?;
    let package_filter = args.optional_string(&["package_filter"])?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    let cursor = args.int("cursor", 0)?;

    let (matches, next_cursor) = search_page(ctx, &apk, kind, &anchor, package_filter.as_deref(), limit, cursor)?;
    let table = args.boolean("table", false)?;
    Ok(render(&matches, next_cursor, table))
}

/// The checks, search, and cursor window of `search_anchors`: the page of matches and the cursor for
/// the next page. `find_references` calls it with the STRING kind for `kind=string`.
pub(crate) fn search_page(
    ctx: &Ctx,
    apk: &str,
    kind: Kind,
    anchor: &str,
    package_filter: Option<&str>,
    limit: i32,
    cursor: i32,
) -> Result<(Vec<Match>, Option<String>), Failure> {
    // Same checks, in the same order, as `SearchAnchors.validateRequest`.
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            format!("Use a positive limit no greater than {MAX_LIMIT}."),
        ));
    }
    if cursor < 0 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "cursor must not be negative.",
            "Use zero for the first page or the returned next_cursor.",
        ));
    }

    let loaded = ctx.repo.load(apk)?;
    let package = package_filter.map(anchor_index::strip_package_l);
    let matches = anchor_index::search(&loaded, kind, anchor, package)?;

    // `searchInMemory`: a cursor past the last match is invalid, and the cursor is the count consumed.
    let start = cursor as usize;
    if start > matches.len() {
        return Err(Failure::new(
            "INVALID_CURSOR",
            "cursor is past the end of the search results.",
            "Restart pagination from the first page by omitting cursor.",
        ));
    }
    let end = (start + limit as usize).min(matches.len());
    let next_cursor = (end < matches.len()).then(|| end.to_string());
    Ok((matches.page(start, end), next_cursor))
}

/// The structured and compact answers for one page, as `dispatchSearchAnchors` builds them.
pub(crate) fn render(matches: &[Match], next_cursor: Option<String>, table: bool) -> DispatchResult {
    let structured = json!({
        "matches": matches.iter().map(match_json).collect::<Vec<Value>>(),
        "next_cursor": next_cursor,
    });
    let compact = compact_no_matches(matches.iter().map(compact_line).collect::<Vec<_>>().join("\n"), table);
    DispatchResult::new(structured, compact)
}

/// `dispatchSearchAnchors`: an explicit `kind` wins, then the first of the typed keys that is present.
fn anchor_kind(args: &Args) -> Result<Kind, Failure> {
    if let Some(raw) = args.optional_string(&["kind"])? {
        return parse_anchor_kind(&raw);
    }
    if args.contains("string") {
        Ok(Kind::String)
    } else if args.contains("type") {
        Ok(Kind::Type)
    } else if args.contains("method") {
        Ok(Kind::Method)
    } else if args.contains("integer") || args.contains("resource_id") {
        Ok(Kind::Integer)
    } else {
        parse_anchor_kind(&args.required_string(&["kind"])?)
    }
}

/// `parseAnchorKind` in `DaemonServer.kt`.
fn parse_anchor_kind(value: &str) -> Result<Kind, Failure> {
    match value.to_lowercase().as_str() {
        "string" => Ok(Kind::String),
        "type" => Ok(Kind::Type),
        "method" => Ok(Kind::Method),
        "integer" | "resource_id" | "id" => Ok(Kind::Integer),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            "kind must be string, type, method, or integer.",
            "Use one of string, type, method, or integer.",
        )),
    }
}

/// The anchor: `anchor` or `query`, else the typed key for the kind.
fn anchor_value(args: &Args, kind: Kind) -> Result<String, Failure> {
    if let Some(anchor) = args.optional_string_or_number(&["anchor", "query"])? {
        return Ok(anchor);
    }
    match kind {
        Kind::String => args.required_string(&["string"]),
        Kind::Type => args.required_string(&["type"]),
        Kind::Method => args.required_string(&["method"]),
        Kind::Integer => args.optional_string_or_number(&["integer", "resource_id"])?.ok_or_else(|| {
            Failure::new("INVALID_ARGUMENT", "integer must be provided.", "Provide --int with a valid integer.")
        }),
    }
}

/// One match as the structured result shows it. Literal keys appear only for integer anchors.
fn match_json(hit: &Match) -> Value {
    let mut object = Map::new();
    object.insert("class".into(), json!(hit.class_descriptor));
    object.insert("method".into(), json!(hit.method));
    object.insert("code_offset".into(), json!(hit.code_offset));
    object.insert("opcode".into(), json!(hit.opcode));
    if let Some(literal) = &hit.literal {
        object.insert("literal".into(), json!(literal));
        object.insert("width_bits".into(), json!(hit.width_bits));
    }
    Value::Object(object)
}

/// One match as the compact result prints it: `class->method @ 0xoffset OPCODE [literal (N-bit)]`.
fn compact_line(hit: &Match) -> String {
    let literal = hit.literal.as_ref().map_or_else(String::new, |literal| {
        let bits = hit.width_bits.map_or_else(String::new, |bits| format!(" ({bits}-bit)"));
        format!(" {literal}{bits}")
    });
    format!(
        "{}->{} @ 0x{:x} {}{}",
        hit.class_descriptor, hit.method, hit.code_offset, hit.opcode, literal
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kinds_case_insensitively() {
        assert_eq!(parse_anchor_kind("STRING").ok(), Some(Kind::String));
        assert_eq!(parse_anchor_kind("Resource_Id").ok(), Some(Kind::Integer));
        assert_eq!(parse_anchor_kind("id").ok(), Some(Kind::Integer));
        let error = parse_anchor_kind("class").err().unwrap();
        assert_eq!(error.message, "kind must be string, type, method, or integer.");
    }

    #[test]
    fn compact_line_shows_the_literal_and_width() {
        let integer = Match {
            class_descriptor: "Lfoo;".into(),
            method: "bar()V".into(),
            code_offset: 26,
            opcode: "CONST/4",
            literal: Some("0x00000001".into()),
            width_bits: Some(32),
        };
        assert_eq!(compact_line(&integer), "Lfoo;->bar()V @ 0x1a CONST/4 0x00000001 (32-bit)");
        let string = Match {
            class_descriptor: "Lfoo;".into(),
            method: "bar()V".into(),
            code_offset: 0,
            opcode: "CONST_STRING",
            literal: None,
            width_bits: None,
        };
        assert_eq!(compact_line(&string), "Lfoo;->bar()V @ 0x0 CONST_STRING");
    }
}
