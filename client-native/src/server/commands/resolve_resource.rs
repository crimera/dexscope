//! `resolve_resource`: resource lookup by id, name, or value, plus the `values`, `references` and
//! `search` operations.
//!
//! Ports `ResolveResource.kt` and `dispatchResolveResource` with its compact renderers. ARSCLib is
//! replaced by the table model in `arsc.rs`; the traversal orders, fallbacks and quirks of the
//! Kotlin code are kept so the output matches byte for byte.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use reseam_apk::axml::{AxmlDocument, AxmlEvent};
use reseam_apk::ResValue;
use serde_json::{Map, Value, json};

use super::arsc::{self, Arsc, Entry, EntryKind, Kind, MapItem, R, config_label, hex_id, malformed};
use crate::server::Ctx;
use crate::server::apk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

pub const DEFAULT_LIMIT: i32 = 25;
pub const MAX_LIMIT: i32 = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Auto,
    Value,
    Name,
    Id,
}

impl By {
    fn wire(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Value => "value",
            Self::Name => "name",
            Self::Id => "id",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    Contains,
    Exact,
    Prefix,
    Regex,
}

impl MatchMode {
    fn wire(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Regex => "regex",
        }
    }
}

/// `DaemonServer.parseEnum`.
fn parse_by(value: Option<&str>) -> R<By> {
    let Some(value) = value else { return Ok(By::Auto) };
    match value.to_lowercase().replace('-', "_").as_str() {
        "auto" => Ok(By::Auto),
        "value" => Ok(By::Value),
        "name" => Ok(By::Name),
        "id" => Ok(By::Id),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("Invalid By value '{value}'."),
            "Use one of: auto, value, name, id.",
        )),
    }
}

fn parse_match_mode(value: Option<&str>, default: MatchMode) -> R<MatchMode> {
    let Some(value) = value else { return Ok(default) };
    match value.to_lowercase().replace('-', "_").as_str() {
        "contains" => Ok(MatchMode::Contains),
        "exact" => Ok(MatchMode::Exact),
        "prefix" => Ok(MatchMode::Prefix),
        "regex" => Ok(MatchMode::Regex),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("Invalid MatchMode value '{value}'."),
            "Use one of: contains, exact, prefix, regex.",
        )),
    }
}

/// `dispatchResolveResource`.
pub fn resolve_resource(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let operation = args.optional_string(&["operation"])?;
    match operation.as_deref().map(str::to_lowercase).as_deref() {
        Some("values") => {
            let query = args.required_string(&["target", "query", "resource"])?;
            let flatten = args.boolean("flatten", false)?;
            return values_operation(ctx, &apk, &query, flatten);
        }
        Some("references" | "refs") => {
            let query = args.required_string(&["target", "query", "resource"])?;
            return references_operation(ctx, &apk, &query);
        }
        Some("search") => {
            let value = args.required_string(&["value", "query"])?;
            let type_filter = args.optional_string(&["type"])?;
            return search_operation(ctx, &apk, &value, type_filter.as_deref());
        }
        None => {}
        Some(_) => {
            return Err(Failure::new(
                "INVALID_ARGUMENT",
                format!("Unknown resource operation '{}'.", operation.as_deref().unwrap_or_default()),
                "Use res values, res refs, or res search; omit operation for legacy resource lookup.",
            ));
        }
    }

    let by = parse_by(args.optional_string(&["by"])?.as_deref())?;
    let type_filter = args.optional_string(&["type"])?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;

    if args.contains("queries") {
        if args.contains("query") || args.contains("resource") {
            return Err(Failure::new(
                "INVALID_ARGUMENT",
                "Provide either query or queries, not both.",
                "Send one query string or a queries array.",
            ));
        }
        let queries = args.string_list("queries")?;
        let match_mode = parse_match_mode(args.optional_string(&["match_mode"])?.as_deref(), MatchMode::Exact)?;
        return batch(ctx, &apk, queries, by, match_mode, type_filter.as_deref(), limit);
    }

    let query = args.required_string(&["query", "resource"])?;
    let match_mode = parse_match_mode(args.optional_string(&["match_mode"])?.as_deref(), MatchMode::Contains)?;
    single(ctx, &apk, &query, by, match_mode, type_filter.as_deref(), limit)
}

fn no_resources(apk: &str) -> Failure {
    Failure::new(
        "NO_RESOURCES",
        format!("APK '{apk}' does not contain a resources.arsc table."),
        "Use an APK with compiled Android resources.arsc.",
    )
}

/// `loadCachedTable`: the path is resolved and the table loaded, or `NO_RESOURCES`.
pub fn load_table(ctx: &Ctx, apk: &str) -> R<std::sync::Arc<Arsc>> {
    arsc::load(ctx, apk)?.ok_or_else(|| no_resources(apk))
}

fn invalid_argument(message: &str, recovery: &str) -> Failure {
    Failure::new("INVALID_ARGUMENT", message, recovery)
}

fn validate_common_options(type_filter: Option<&str>, limit: i32) -> R<()> {
    if type_filter.is_some_and(str::is_empty) {
        return Err(invalid_argument(
            "type must be a non-empty string when provided.",
            "Omit type or provide an Android resource type such as string or drawable.",
        ));
    }
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid_argument(
            &format!("limit must be between 1 and {MAX_LIMIT}."),
            "Use a limit within the documented range.",
        ));
    }
    Ok(())
}

fn single(ctx: &Ctx, apk: &str, query: &str, by: By, mode: MatchMode, type_filter: Option<&str>, limit: i32) -> CommandResult {
    if query.is_empty() {
        return Err(invalid_argument(
            "query must be a non-empty string.",
            "Provide visible text, a resource name, or a resource ID.",
        ));
    }
    validate_common_options(type_filter, limit)?;
    let table = load_table(ctx, apk)?;
    let resolver = Resolver::new(&table);
    let resources = resolver.resolve_query(apk, query, by, mode, type_filter, limit as usize)?;
    let structured = json!({
        "query": query,
        "by": by.wire(),
        "match_mode": mode.wire(),
        "resources": resources.iter().map(Resource::to_json).collect::<Vec<_>>(),
    });
    Ok(DispatchResult::new(structured, compact_resources(&resources)))
}

fn batch(
    ctx: &Ctx,
    apk: &str,
    queries: Vec<String>,
    by: By,
    mode: MatchMode,
    type_filter: Option<&str>,
    limit: i32,
) -> CommandResult {
    if queries.is_empty() {
        return Err(invalid_argument(
            "queries must contain at least one resource query.",
            "Provide one or more visible texts, resource names, or resource IDs.",
        ));
    }
    for (index, query) in queries.iter().enumerate() {
        if query.trim().is_empty() {
            return Err(invalid_argument(
                &format!("queries[{index}] must be a non-empty string."),
                "Provide visible text, a resource name, or a resource ID.",
            ));
        }
    }
    validate_common_options(type_filter, limit)?;
    let table = load_table(ctx, apk)?;
    let resolver = Resolver::new(&table);
    let mut results: Vec<Resource> = Vec::new();
    let mut unmapped: Vec<String> = Vec::new();
    for query in queries {
        let found = match resolver.resolve_query(apk, &query, by, mode, type_filter, limit as usize) {
            Ok(found) => found,
            Err(failure) if failure.code == "INVALID_RESOURCE_ID" => Vec::new(),
            Err(failure) => return Err(failure),
        };
        if found.is_empty() {
            unmapped.push(query);
        } else {
            results.extend(found);
        }
    }
    let structured = json!({
        "apk": apk,
        "results": results.iter().map(Resource::to_json).collect::<Vec<_>>(),
        "unmapped": unmapped,
    });
    Ok(DispatchResult::new(structured, compact_resources(&results)))
}

struct Resource {
    id: u32,
    kind: String,
    name: String,
    package: String,
    values: Vec<String>,
}

impl Resource {
    fn to_json(&self) -> Value {
        json!({
            "hex_id": hex_id(self.id),
            "id": self.id as i32,
            "type": self.kind,
            "name": self.name,
            "package": self.package,
            "values": self.values,
        })
    }
}

fn compact_resources(resources: &[Resource]) -> String {
    if resources.is_empty() {
        return "NO_MATCH".to_string();
    }
    resources
        .iter()
        .map(|resource| {
            let values = resource.values.join(" | ");
            let mut line = format!("{} {}:{}/{}", hex_id(resource.id), resource.package, resource.kind, resource.name);
            if !values.is_empty() {
                line.push_str(" = ");
                line.push_str(&values);
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------------------------
// Rendering values.
// ---------------------------------------------------------------------------------------------

struct Rendered {
    value: String,
    reference: Option<String>,
    resolved_value: Option<String>,
    status: &'static str,
}

impl Rendered {
    fn literal(value: String) -> Self {
        Self { value, reference: None, resolved_value: None, status: "literal" }
    }
}

/// Kotlin's `equals(other, ignoreCase = true)`.
pub fn equals_ignore_case(a: &str, b: &str) -> bool {
    let mut left = a.chars();
    let mut right = b.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                let upper = |c: char| {
                    let mut it = c.to_uppercase();
                    match (it.next(), it.next()) {
                        (Some(u), None) => u,
                        _ => c,
                    }
                };
                let lower = |c: char| {
                    let mut it = c.to_lowercase();
                    match (it.next(), it.next()) {
                        (Some(l), None) => l,
                        _ => c,
                    }
                };
                if upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)) {
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
}

/// Natural `String` ordering of Kotlin: by UTF-16 code unit.
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

pub struct Resolver<'a> {
    pub table: &'a Arsc,
    type_names: std::cell::RefCell<HashMap<u16, Option<String>>>,
}

impl<'a> Resolver<'a> {
    pub fn new(table: &'a Arsc) -> Self {
        Self { table, type_names: Default::default() }
    }

    /// `ResourceEntry.getType`, cached per type id.
    pub fn type_name(&self, id: u32) -> R<Option<String>> {
        let type_id = (id >> 16) as u16;
        if let Some(cached) = self.type_names.borrow().get(&type_id) {
            return Ok(cached.clone());
        }
        let name = self.table.type_name(id)?;
        self.type_names.borrow_mut().insert(type_id, name.clone());
        Ok(name)
    }

    /// `resourceLabel(tableBlock.getResource(id), id, prefix)`.
    pub fn label(&self, id: u32, prefix: &str) -> R<String> {
        if self.table.exists(id) {
            let kind = self.type_name(id)?;
            let name = self.table.name(id)?;
            if let (Some(kind), Some(name)) = (kind, name) {
                return Ok(format!("{prefix}{kind}/{name}"));
            }
        }
        Ok(format!("{prefix}{}", hex_id(id)))
    }

    /// `ResourceEntry.getMatchingOrAny` followed by Kotlin's fallbacks.
    fn matching_entry(&self, id: u32, config: &[u8]) -> R<Option<Entry<'a>>> {
        let table: &'a Arsc = self.table;
        let entries = table.entries(id)?;
        let chosen = get_matching_or_any(&entries, config);
        Ok(chosen.map(|index| entries.into_iter().nth(index).expect("index is in range")))
    }

    /// `renderValue` of a style bag item: a `ResValueMap` decodes integers through its attribute.
    fn render_map_item(&self, item: MapItem, config: &[u8], owner: &Arsc) -> R<Rendered> {
        if matches!(Kind::of(item.value), Some(Kind::Dec | Kind::Hex)) {
            if (0x0100_0000..=0x0100_0009).contains(&item.name_id) {
                // The attribute-type pseudo names decode their data as format lists.
                return Err(malformed("unexpected table layout"));
            }
            if let Some(text) = self.decode_attribute_data(item.name_id, item.value.data)? {
                return Ok(Rendered::literal(text));
            }
        }
        self.render_value(item.value, config, owner)
    }

    /// `ResourceEntry.decodeAttributeData`: the enum or flag names an attribute gives `data`.
    fn decode_attribute_data(&self, attribute: u32, data: u32) -> R<Option<String>> {
        if !self.table.exists(attribute) {
            return Ok(None);
        }
        let entries = self.table.entries(attribute)?;
        let Some(entry) = entries.iter().find(|entry| arsc::is_default(entry.config)).or_else(|| entries.first()) else {
            return Ok(None);
        };
        let EntryKind::Complex { items, .. } = &entry.value else { return Ok(None) };
        let is_type = |id: u32| (0x0100_0000..=0x0100_0009).contains(&id);
        let Some(format) = items.iter().find(|item| item.name_id == 0x0100_0000) else { return Ok(None) };
        let is_flag = format.value.data & 0x2_0000 == 0x2_0000;

        let mut found: Vec<&MapItem> = Vec::new();
        if is_flag {
            let mut slots: Vec<Option<&MapItem>> = vec![None; items.len()];
            let mut single = None;
            for item in items.iter().filter(|item| !is_type(item.name_id)) {
                let flag = item.value.data;
                if data & flag != flag {
                    continue;
                }
                if data == flag {
                    single = Some(item);
                    break;
                }
                // `indexOf`: the slot this flag takes, or none when a found flag already covers it.
                let mut slot = None;
                for (index, taken) in slots.iter().enumerate() {
                    match taken {
                        None => {
                            slot = Some(index);
                            break;
                        }
                        Some(taken) => {
                            let existing = taken.value.data;
                            if existing == 0 {
                                slot = Some(index);
                                break;
                            }
                            if existing & flag == flag {
                                break;
                            }
                            if existing & flag == existing {
                                slot = Some(index);
                                break;
                            }
                        }
                    }
                }
                if let Some(slot) = slot {
                    slots[slot] = Some(item);
                }
            }
            match single {
                Some(item) => found.push(item),
                None => found.extend(slots.into_iter().flatten()),
            }
        } else if let Some(item) = items.iter().find(|item| !is_type(item.name_id) && item.value.data == data) {
            found.push(item);
        }
        if found.is_empty() {
            return Ok(None);
        }
        let mut names = Vec::with_capacity(found.len());
        for item in found {
            let name = if self.table.exists(item.name_id) { self.table.name(item.name_id)? } else { None };
            match name {
                Some(name) => names.push(name),
                None => return Ok(None),
            }
        }
        Ok(Some(names.join("|")))
    }

    fn render_value(&self, value: ResValue, config: &[u8], owner: &Arsc) -> R<Rendered> {
        let Some(kind) = Kind::of(value) else { return Ok(Rendered::literal("(unknown)".to_string())) };
        if matches!(kind, Kind::Reference | Kind::DynamicReference) {
            let first_label = self.label(value.data, "@")?;
            return self.resolve_reference(value.data, config, first_label);
        }
        if matches!(kind, Kind::Attribute | Kind::DynamicAttribute) {
            return Ok(Rendered {
                value: self.label(value.data, "?")?,
                reference: None,
                resolved_value: None,
                status: "attribute",
            });
        }
        Ok(Rendered::literal(self.render_literal(value, kind, owner)?))
    }

    fn resolve_reference(&self, initial: u32, config: &[u8], initial_label: String) -> R<Rendered> {
        let mut visited = HashSet::new();
        let mut target_id = initial;
        loop {
            let rendered = |resolved: Option<String>, status: &'static str| Rendered {
                value: initial_label.clone(),
                reference: Some(initial_label.clone()),
                resolved_value: resolved,
                status,
            };
            if !visited.insert(target_id) {
                return Ok(rendered(None, "cycle"));
            }
            if !self.table.exists(target_id) {
                return Ok(rendered(Some(format!("@{}", hex_id(target_id))), "missing"));
            }
            let Some(entry) = self.matching_entry(target_id, config)? else {
                return Ok(rendered(Some(self.label(target_id, "@")?), "missing"));
            };
            if entry.is_complex() {
                return Ok(rendered(Some(self.label(target_id, "@")?), "complex"));
            }
            let Some(value) = entry.scalar() else {
                return Ok(rendered(Some(self.label(target_id, "@")?), "missing"));
            };
            if matches!(Kind::of(value), Some(Kind::Reference | Kind::DynamicReference)) {
                target_id = value.data;
                continue;
            }
            let inner = self.render_value(value, config, entry.owner)?;
            return Ok(rendered(Some(inner.value), "resolved"));
        }
    }

    fn render_literal(&self, value: ResValue, kind: Kind, owner: &Arsc) -> R<String> {
        if kind.is_color() {
            return Ok(format_color(kind, value.data));
        }
        if kind == Kind::Null {
            return Ok(if value.data == 1 { "@empty" } else { "@null" }.to_string());
        }
        if kind == Kind::String {
            return Ok(owner.string_xml(value.data)?.unwrap_or_else(|| "(unknown)".to_string()));
        }
        Ok(arsc::decode_scalar(kind, value.data).unwrap_or_else(|| "(unknown)".to_string()))
    }

    /// `ResourceEntry.getStringValues` of resource `id`: strings of its entries, following references.
    pub fn string_values(&self, id: u32) -> R<Vec<Option<String>>> {
        let mut out = Vec::new();
        for entry in self.table.entries(id)? {
            self.entry_strings(&entry, &mut out, 0)?;
        }
        Ok(out)
    }

    fn entry_strings(&self, entry: &Entry<'_>, out: &mut Vec<Option<String>>, depth: u32) -> R<()> {
        let Some(value) = entry.scalar() else { return Ok(()) };
        let Some(kind) = Kind::of(value) else { return Err(malformed("unexpected table layout")) };
        if kind == Kind::String {
            out.push(entry.owner.string_xml(value.data)?);
            return Ok(());
        }
        if !kind.is_reference() {
            return Ok(());
        }
        if depth > 32 {
            return Err(malformed("unexpected table layout"));
        }
        for resolved in self.resolve_all(value.data)? {
            self.entry_strings(&resolved, out, depth + 1)?;
        }
        Ok(())
    }

    /// `ReferenceResolver.resolveAll`.
    fn resolve_all(&self, id: u32) -> R<Vec<Entry<'a>>> {
        let mut results = Vec::new();
        let mut resolved = HashSet::new();
        self.resolve_reference_into(id, &mut resolved, &mut results)?;
        Ok(results)
    }

    fn resolve_reference_into(
        &self,
        id: u32,
        resolved: &mut HashSet<u32>,
        results: &mut Vec<Entry<'a>>,
    ) -> R<()> {
        if id == 0 || !resolved.insert(id) {
            return Ok(());
        }
        if !self.table.exists(id) {
            return Ok(());
        }
        for entry in self.table.entries(id)? {
            match entry.value {
                EntryKind::Complex { .. } => results.push(entry),
                EntryKind::Scalar(value) => {
                    if Kind::of(value) == Some(Kind::Reference) {
                        self.resolve_reference_into(value.data, resolved, results)?;
                    } else {
                        results.push(entry);
                    }
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Legacy lookup.
    // -----------------------------------------------------------------------------------------

    fn resolve_query(
        &self,
        apk: &str,
        query: &str,
        by: By,
        mode: MatchMode,
        type_filter: Option<&str>,
        limit: usize,
    ) -> R<Vec<Resource>> {
        let effective = if by == By::Auto { detect_by(query) } else { by };
        let matcher = Matcher::build(query, mode)?;
        match effective {
            By::Id => self.resolve_by_id(apk, query, type_filter),
            By::Name => self.resolve_by_name(apk, type_filter, &matcher, limit),
            By::Value => self.resolve_by_value(apk, type_filter, &matcher, limit),
            By::Auto => Err(malformed("unexpected table layout")),
        }
    }

    fn matches_type(&self, id: u32, type_filter: Option<&str>) -> R<bool> {
        let Some(requested) = type_filter else { return Ok(true) };
        Ok(self.type_name(id)?.is_some_and(|name| equals_ignore_case(requested, &name)))
    }

    fn resolve_by_id(&self, apk: &str, query: &str, type_filter: Option<&str>) -> R<Vec<Resource>> {
        let id = parse_resource_id(query, apk)?;
        if !self.table.exists(id) {
            return Err(invalid_resource_id(query, apk));
        }
        if !self.matches_type(id, type_filter)? {
            return Ok(Vec::new());
        }
        Ok(vec![self.to_resource(id, apk, None)?])
    }

    fn resolve_by_name(&self, apk: &str, type_filter: Option<&str>, matcher: &Matcher, limit: usize) -> R<Vec<Resource>> {
        let mut results = Vec::new();
        for id in self.table.all_resource_ids() {
            if results.len() >= limit {
                break;
            }
            if !self.matches_type(id, type_filter)? {
                continue;
            }
            let Some(name) = self.table.name(id)? else { continue };
            if matcher.matches(&name) {
                results.push(self.to_resource(id, apk, None)?);
            }
        }
        Ok(results)
    }

    fn resolve_by_value(&self, apk: &str, type_filter: Option<&str>, matcher: &Matcher, limit: usize) -> R<Vec<Resource>> {
        let mut results = Vec::new();
        for id in self.table.all_resource_ids() {
            if results.len() >= limit {
                break;
            }
            if !self.matches_type(id, type_filter)? {
                continue;
            }
            let mut matched: Vec<String> = Vec::new();
            for value in self.string_values(id)?.into_iter().flatten() {
                if matcher.matches(&value) && !matched.contains(&value) {
                    matched.push(value);
                }
            }
            if !matched.is_empty() && self.table.name(id)?.is_some() {
                results.push(self.to_resource(id, apk, Some(matched))?);
            }
        }
        Ok(results)
    }

    fn to_resource(&self, id: u32, apk: &str, values: Option<Vec<String>>) -> R<Resource> {
        let Some(name) = self.table.name(id)? else {
            return Err(Failure::new(
                "RESOURCE_PARSE_FAILED",
                format!("Resource entry in APK '{apk}' does not have a defined name."),
                "Replace or re-obtain the APK with a complete resources.arsc table.",
            ));
        };
        let Some(kind) = self.type_name(id)? else {
            return Err(Failure::new(
                "RESOURCE_PARSE_FAILED",
                format!("Resource '{name}' in APK '{apk}' does not have a defined type."),
                "Replace or re-obtain the APK with a complete resources.arsc table.",
            ));
        };
        let values = match values {
            Some(values) => values,
            None => {
                let mut unique: Vec<String> = Vec::new();
                for value in self.string_values(id)?.into_iter().flatten() {
                    if !unique.contains(&value) {
                        unique.push(value);
                    }
                }
                unique
            }
        };
        Ok(Resource { id, kind, name, package: self.table.package_name_of(id), values })
    }
}

/// `ResourceEntry.getMatchingOrAny`: the index of the entry it picks.
fn get_matching_or_any(entries: &[Entry<'_>], config: &[u8]) -> Option<usize> {
    let no_region = arsc::region_is_null(config);
    let mut found = find_matching(entries, config, no_region);
    if !no_region && found.is_none() {
        let reduced = arsc::without_region(config);
        found = find_matching(entries, &reduced, true);
    }
    found.or(if entries.is_empty() { None } else { Some(0) })
}

fn find_matching(entries: &[Entry<'_>], config: &[u8], default_if_not_found: bool) -> Option<usize> {
    let mut default_entry = None;
    let mut result = None;
    for (index, entry) in entries.iter().enumerate() {
        if arsc::same_config(config, entry.config) {
            return Some(index);
        }
        if result.is_none() {
            if arsc::more_specific(entry.config, config) {
                result = Some(index);
            } else if default_if_not_found && default_entry.is_none() && arsc::is_default(entry.config) {
                default_entry = Some(index);
            }
        }
    }
    result.or(default_entry)
}

fn format_color(kind: Kind, data: u32) -> String {
    let argb: u32 = match kind {
        Kind::ColorRgb8 => data | 0xff00_0000,
        Kind::ColorArgb4 => {
            let alpha = (data >> 12 & 0xf) * 17;
            let red = (data >> 8 & 0xf) * 17;
            let green = (data >> 4 & 0xf) * 17;
            let blue = (data & 0xf) * 17;
            alpha << 24 | red << 16 | green << 8 | blue
        }
        Kind::ColorRgb4 => {
            let red = (data >> 8 & 0xf) * 17;
            let green = (data >> 4 & 0xf) * 17;
            let blue = (data & 0xf) * 17;
            0xff00_0000 | red << 16 | green << 8 | blue
        }
        _ => data,
    };
    format!("#{argb:08x}")
}

// ---------------------------------------------------------------------------------------------
// Queries.
// ---------------------------------------------------------------------------------------------

enum Matcher {
    Contains(String),
    Exact(String),
    Prefix(String),
    Regex(regex::bytes::Regex),
    /// A pattern only `fancy_regex` accepts (lookaround, back-references).
    Fancy(super::regex_compat::CompatRegex),
}

impl Matcher {
    fn build(query: &str, mode: MatchMode) -> R<Self> {
        Ok(match mode {
            MatchMode::Contains => Self::Contains(query.to_lowercase()),
            MatchMode::Exact => Self::Exact(query.to_lowercase()),
            MatchMode::Prefix => Self::Prefix(query.to_lowercase()),
            // Java's IGNORE_CASE and `\w` are ASCII-only, so the bytes engine runs without Unicode.
            MatchMode::Regex => match regex::bytes::RegexBuilder::new(query).case_insensitive(true).unicode(false).build() {
                Ok(regex) => Self::Regex(regex),
                Err(_) => match super::regex_compat::CompatRegex::new(query, true) {
                    Ok(regex) => Self::Fancy(regex),
                    Err(detail) => {
                        let detail = detail.rsplit_once("': ").map_or(detail.as_str(), |(_, rest)| rest);
                        return Err(Failure::new(
                            "INVALID_ARGUMENT",
                            format!("query is not a valid regular expression: {}", detail.lines().next().unwrap_or_default()),
                            "Correct the regular expression or use contains, exact, or prefix matching.",
                        ));
                    }
                },
            },
        })
    }

    fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::Contains(query) => candidate.to_lowercase().contains(query.as_str()),
            Self::Exact(query) => candidate.to_lowercase() == *query,
            Self::Prefix(query) => candidate.to_lowercase().starts_with(query.as_str()),
            Self::Regex(regex) => regex.is_match(candidate.as_bytes()),
            Self::Fancy(regex) => regex.is_match(candidate),
        }
    }
}

const UINT32_MAX: i64 = 0xffff_ffff;

fn all_hex(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// `AUTO_ID_PATTERN`: `0x` and one to eight hex digits, or exactly eight hex digits.
fn matches_auto_id(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    if let Some(digits) = lower.strip_prefix("0x") {
        return all_hex(digits) && digits.len() <= 8;
    }
    all_hex(&lower) && lower.len() == 8
}

fn to_long(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

fn detect_by(query: &str) -> By {
    let starts_hex = query.len() >= 2 && query[..2].eq_ignore_ascii_case("0x");
    if starts_hex
        || matches_auto_id(query)
        || to_long(query).is_some_and(|value| (i64::from(i32::MIN)..=UINT32_MAX).contains(&value))
    {
        return By::Id;
    }
    if !query.is_empty() && query.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
        return By::Name;
    }
    By::Value
}

fn invalid_resource_id(query: &str, apk: &str) -> Failure {
    Failure::new(
        "INVALID_RESOURCE_ID",
        format!("Resource ID '{query}' is not a valid 32-bit resource identifier in APK '{apk}'."),
        "Verify the hex ID or search by resource name instead.",
    )
}

/// `parseResourceId`.
fn parse_resource_id(query: &str, apk: &str) -> R<u32> {
    let lower = query.to_ascii_lowercase();
    let is_hex = lower.starts_with("0x") || (query.len() == 8 && all_hex(query));
    let parsed = if is_hex {
        let digits = query.strip_prefix("0x").unwrap_or(query);
        let digits = digits.strip_prefix("0X").unwrap_or(digits);
        if all_hex(digits) { i64::from_str_radix(digits, 16).ok() } else { None }
    } else {
        to_long(query)
    };
    match parsed {
        Some(value) if (i64::from(i32::MIN)..=UINT32_MAX).contains(&value) => Ok(value as u32),
        _ => Err(invalid_resource_id(query, apk)),
    }
}

// ---------------------------------------------------------------------------------------------
// Operations.
// ---------------------------------------------------------------------------------------------

fn validate_detail_query(query: &str) -> R<()> {
    if query.trim().is_empty() {
        return Err(invalid_argument(
            "resource query must not be empty.",
            "Provide a resource ID, a name, or a value to search for.",
        ));
    }
    Ok(())
}

/// `findTargetResources`: resource ids a `values` or `references` query names.
fn find_target_resources(resolver: &Resolver<'_>, raw_query: &str, apk: &str) -> R<Vec<u32>> {
    let trimmed = raw_query.trim();
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let query = match without_at.find(':') {
        Some(at) => &without_at[at + 1..],
        None => without_at,
    };
    if query.is_empty() {
        return Err(invalid_argument(
            "resource query must not be empty.",
            "Provide a resource ID, name, or type/name such as color/igds_prism_black.",
        ));
    }
    let looks_like_id = (query.len() >= 2 && query[..2].eq_ignore_ascii_case("0x"))
        || (query.len() == 8 && all_hex(query))
        || to_long(query).is_some();
    if looks_like_id {
        let id = parse_resource_id(query, apk)?;
        if !resolver.table.exists(id) {
            return Err(Failure::new(
                "INVALID_RESOURCE_ID",
                format!("Resource ID '{raw_query}' is not present in APK '{apk}'."),
                "Verify the ID or search by a resource name such as color/igds_prism_black.",
            ));
        }
        return Ok(vec![id]);
    }
    let (requested_type, requested_name) = match query.split_once('/') {
        Some((kind, name)) => (Some(kind), name),
        None => (None, query),
    };
    let mut matches = Vec::new();
    for id in resolver.table.all_resource_ids() {
        let Some(name) = resolver.table.name(id)? else { continue };
        if !equals_ignore_case(requested_name, &name) {
            continue;
        }
        if let Some(requested_type) = requested_type {
            if !resolver.type_name(id)?.is_some_and(|kind| equals_ignore_case(requested_type, &kind)) {
                continue;
            }
        }
        matches.push(id);
    }
    if matches.is_empty() {
        return Err(Failure::new(
            "RESOURCE_NOT_FOUND",
            format!("Resource '{raw_query}' was not found in APK '{apk}'."),
            "Check the resource name or use its numeric ID.",
        ));
    }
    matches.sort_by_key(|id| *id as i32);
    Ok(matches)
}

fn is_style_entry(resolver: &Resolver<'_>, id: u32) -> R<bool> {
    Ok(resolver.type_name(id)?.is_some_and(|kind| equals_ignore_case(&kind, "style")))
}

struct StyleItem {
    name: String,
    id: String,
    rendered: Rendered,
    inherited: bool,
}

struct Configuration {
    label: String,
    value: String,
    reference: Option<String>,
    resolved_value: Option<String>,
    status: String,
    parent: Option<String>,
    items: Vec<StyleItem>,
    file_encoding: Option<LayoutBundle>,
}

struct LayoutBundle {
    offset: String,
    size: String,
    crc16: String,
}

/// `parseLayoutBundleReference`: `L|<hex>|<hex>|<hex>`.
fn parse_layout_bundle(value: &str) -> Option<LayoutBundle> {
    let rest = value.strip_prefix(['L', 'l'])?;
    let mut parts = rest.strip_prefix('|')?.split('|');
    let (offset, size, crc) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || ![offset, size, crc].iter().all(|part| all_hex(part)) {
        return None;
    }
    Some(LayoutBundle {
        offset: format!("0x{}", offset.to_uppercase()),
        size: format!("0x{}", size.to_uppercase()),
        crc16: format!("0x{}", crc.to_uppercase()),
    })
}

fn values_operation(ctx: &Ctx, apk: &str, query: &str, flatten: bool) -> CommandResult {
    validate_detail_query(query)?;
    let table = load_table(ctx, apk)?;
    let resolver = Resolver::new(&table);
    let targets = find_target_resources(&resolver, query, apk)?;
    let mut details = Vec::new();
    for id in targets {
        details.push(detailed_resource(&resolver, id, flatten)?);
    }
    let structured = json!({
        "operation": "values",
        "apk": apk,
        "query": query,
        "flatten_style": flatten,
        "resources": details.iter().map(Detailed::to_json).collect::<Vec<_>>(),
    });
    Ok(DispatchResult::new(structured, compact_values(&details)))
}

struct Detailed {
    id: u32,
    kind: String,
    name: String,
    package: String,
    configurations: Vec<Configuration>,
}

impl Detailed {
    fn to_json(&self) -> Value {
        json!({
            "hex_id": hex_id(self.id),
            "id": self.id as i32,
            "type": self.kind,
            "name": self.name,
            "package": self.package,
            "configurations": self.configurations.iter().map(Configuration::to_json).collect::<Vec<_>>(),
        })
    }
}

impl Configuration {
    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("configuration".into(), json!(self.label));
        map.insert("value".into(), json!(self.value));
        map.insert("reference".into(), json!(self.reference));
        map.insert("resolved_value".into(), json!(self.resolved_value));
        map.insert("resolution_status".into(), json!(self.status));
        map.insert("parent".into(), json!(self.parent));
        map.insert("items".into(), Value::Array(self.items.iter().map(StyleItem::to_json).collect()));
        map.insert(
            "file_encoding".into(),
            match &self.file_encoding {
                Some(file) => json!({
                    "bundle_asset": "assets/layouts.bin.xz",
                    "compression": "xz",
                    "payload_format": "Android binary XML",
                    "offset": file.offset,
                    "size": file.size,
                    "crc16": file.crc16,
                }),
                None => Value::Null,
            },
        );
        Value::Object(map)
    }
}

impl StyleItem {
    fn to_json(&self) -> Value {
        json!({
            "attribute": self.name,
            "id": self.id,
            "value": self.rendered.value,
            "reference": self.rendered.reference,
            "resolved_value": self.rendered.resolved_value,
            "resolution_status": self.rendered.status,
            "inherited": self.inherited,
        })
    }
}

fn detailed_resource(resolver: &Resolver<'_>, id: u32, flatten: bool) -> R<Detailed> {
    let table = resolver.table;
    let name = table.name(id)?.unwrap_or_else(|| "<unnamed>".to_string());
    let kind = resolver.type_name(id)?.unwrap_or_else(|| "<unknown>".to_string());
    let style = is_style_entry(resolver, id)?;
    let mut configurations = Vec::new();
    for entry in table.entries(id)? {
        let config = entry.config;
        let mut parent = None;
        if style {
            // `StyleBag.create` is null for a scalar entry of a style type, which Kotlin dereferences.
            let EntryKind::Complex { parent: parent_id, .. } = &entry.value else { return Err(malformed("unexpected table layout")) };
            if *parent_id != 0 {
                parent = Some(match table.exists(*parent_id) {
                    true => table.name(*parent_id)?.unwrap_or_else(|| hex_id(*parent_id)),
                    false => hex_id(*parent_id),
                });
            }
        }
        let rendered = match entry.scalar() {
            Some(value) => Some(resolver.render_value(value, config, entry.owner)?),
            None => None,
        };
        let value = if style {
            "(style)".to_string()
        } else if let Some(rendered) = &rendered {
            rendered.value.clone()
        } else if entry.is_complex() {
            "(complex)".to_string()
        } else {
            "(empty)".to_string()
        };
        let file_encoding = if equals_ignore_case(&kind, "layout") {
            parse_layout_bundle(rendered.as_ref().map_or("", |r| r.value.as_str()))
        } else {
            None
        };
        let status = match &rendered {
            Some(rendered) => rendered.status.to_string(),
            None if style => "style".to_string(),
            None => "complex".to_string(),
        };
        let items = if style { style_items(resolver, &entry, config, flatten)? } else { Vec::new() };
        configurations.push(Configuration {
            label: config_label(config)?,
            value,
            reference: rendered.as_ref().and_then(|r| r.reference.clone()),
            resolved_value: rendered.as_ref().and_then(|r| r.resolved_value.clone()),
            status,
            parent,
            items,
            file_encoding,
        });
    }
    configurations.sort_by(|a, b| cmp_utf16(&a.label, &b.label));
    Ok(Detailed { id, kind, name, package: table.package_name_of(id), configurations })
}

fn style_items(resolver: &Resolver<'_>, style_entry: &Entry<'_>, config: &[u8], flatten: bool) -> R<Vec<StyleItem>> {
    let table = resolver.table;
    // (attribute id, item, inherited) in first-insertion order.
    let mut items: Vec<(u32, MapItem, bool, &Arsc)> = Vec::new();
    let mut visited = HashSet::new();

    fn collect<'a>(
        resolver: &Resolver<'a>,
        current: &Entry<'a>,
        inherited: bool,
        config: &[u8],
        flatten: bool,
        visited: &mut HashSet<u32>,
        items: &mut Vec<(u32, MapItem, bool, &'a Arsc)>,
    ) -> R<()> {
        if !visited.insert(current.resource_id) {
            return Ok(());
        }
        let EntryKind::Complex { parent, items: bag } = &current.value else { return Err(malformed("unexpected table layout")) };
        if flatten && *parent != 0 && resolver.table.exists(*parent) {
            if let Some(parent_entry) = resolver.matching_entry(*parent, config)? {
                if is_style_entry(resolver, parent_entry.resource_id)? {
                    collect(resolver, &parent_entry, true, config, flatten, visited, items)?;
                }
            }
        }
        for item in bag {
            match items.iter_mut().find(|(id, _, _, _)| *id == item.name_id) {
                Some(slot) => *slot = (item.name_id, *item, inherited, current.owner),
                None => items.push((item.name_id, *item, inherited, current.owner)),
            }
        }
        Ok(())
    }

    collect(resolver, style_entry, false, config, flatten, &mut visited, &mut items)?;
    let mut out = Vec::new();
    for (id, item, inherited, owner) in items {
        let attribute_name = if table.exists(id) {
            match table.name(id)? {
                Some(name) => name,
                None => unknown_name(resolver, id)?,
            }
        } else {
            unknown_name(resolver, id)?
        };
        let rendered = resolver.render_map_item(item, config, owner)?;
        out.push(StyleItem { name: attribute_name, id: hex_id(id), rendered, inherited });
    }
    out.sort_by(|a, b| cmp_utf16(&a.name, &b.name));
    Ok(out)
}

/// `StyleBagItem.name` (`ResValueMap.decodeName(true)`) when the attribute has no name of its own.
fn unknown_name(resolver: &Resolver<'_>, id: u32) -> R<String> {
    let is_resource_id = id != 0 && id & 0x00ff_0000 != 0 && id & 0xff00_0000 != 0;
    if !is_resource_id {
        // `getAttributeType()` of special names decides here; not reproduced.
        return if id == 0 { Ok(hex_id(id)) } else { Err(malformed("unexpected table layout")) };
    }
    if resolver.table.exists(id) {
        // Declared but unnamed: ARSCLib's `isDeclared` is false, so the unknown-name form applies.
    }
    Ok(format!("r0x{id:08x}"))
}

fn compact_values(resources: &[Detailed]) -> String {
    if resources.is_empty() {
        return "NO_MATCH".to_string();
    }
    let mut out = String::new();
    for (index, resource) in resources.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{} {}:{}/{}", hex_id(resource.id), resource.package, resource.kind, resource.name));
        for config in &resource.configurations {
            out.push_str(&format!("\n  {} = {}", config.label, config.value));
            if let (Some(_), Some(resolved)) = (&config.reference, &config.resolved_value) {
                out.push_str(&format!(" -> {resolved}"));
            }
            if let Some(parent) = &config.parent {
                out.push_str(&format!(" parent={parent}"));
            }
            if let Some(file) = &config.file_encoding {
                out.push_str(&format!(
                    " [binary XML payload in assets/layouts.bin.xz; XZ compressed; offset={} size={} crc16={}]",
                    file.offset, file.size, file.crc16
                ));
            }
            for item in &config.items {
                out.push_str("\n    ");
                if item.inherited {
                    out.push_str("(inherited) ");
                }
                out.push_str(&format!("{}({}) = {}", item.name, item.id, item.rendered.value));
                if let (Some(_), Some(resolved)) = (&item.rendered.reference, &item.rendered.resolved_value) {
                    out.push_str(&format!(" -> {resolved}"));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// References.
// ---------------------------------------------------------------------------------------------

struct ReferenceHit {
    configuration: String,
    source_type: String,
    source_name: String,
    source_id: Option<String>,
    location: String,
    reference: String,
}

fn references_operation(ctx: &Ctx, apk: &str, query: &str) -> CommandResult {
    validate_detail_query(query)?;
    let table = load_table(ctx, apk)?;
    let resolver = Resolver::new(&table);
    let targets: HashSet<u32> = find_target_resources(&resolver, query, apk)?.into_iter().collect();
    let mut hits: Vec<ReferenceHit> = Vec::new();
    scan_table_references(&resolver, &targets, &mut hits)?;
    let path = apk::resolve(apk)?;
    let (scanned, skipped) = scan_xml_references(&resolver, &path, &targets, &mut hits)?;

    let mut seen = HashSet::new();
    hits.retain(|hit| {
        seen.insert((
            hit.configuration.clone(),
            hit.source_type.clone(),
            hit.source_name.clone(),
            hit.source_id.clone(),
            hit.location.clone(),
            hit.reference.clone(),
        ))
    });
    hits.sort_by(|a, b| {
        cmp_utf16(&a.source_name, &b.source_name)
            .then_with(|| cmp_utf16(&a.configuration, &b.configuration))
            .then_with(|| cmp_utf16(&a.location, &b.location))
    });

    let structured = json!({
        "operation": "references",
        "apk": apk,
        "query": query,
        "references": hits.iter().map(|hit| json!({
            "configuration": hit.configuration,
            "source_type": hit.source_type,
            "source_name": hit.source_name,
            "source_id": hit.source_id,
            "location": hit.location,
            "reference": hit.reference,
        })).collect::<Vec<_>>(),
        "xml_files_scanned": scanned,
        "xml_files_skipped": skipped,
    });
    let mut compact = String::new();
    if hits.is_empty() {
        compact.push_str("NO_REFERENCES");
    }
    for (index, hit) in hits.iter().enumerate() {
        if index > 0 {
            compact.push('\n');
        }
        compact.push_str(&format!("{} {} {} -> {}", hit.source_name, hit.configuration, hit.location, hit.reference));
    }
    compact.push_str(&format!("\n# XML files scanned: {scanned}"));
    if skipped > 0 {
        compact.push_str(&format!("; skipped: {skipped}"));
    }
    Ok(DispatchResult::new(structured, compact))
}

fn scan_table_references(resolver: &Resolver<'_>, targets: &HashSet<u32>, hits: &mut Vec<ReferenceHit>) -> R<()> {
    let table = resolver.table;
    for id in table.all_resource_ids() {
        let entries = table.entries(id)?;
        if entries.is_empty() {
            continue;
        }
        let kind = resolver.type_name(id)?;
        let name = table.name(id)?;
        let source_name = format!("{}/{}", kind.as_deref().unwrap_or("null"), name.as_deref().unwrap_or("null"));
        let style = is_style_entry(resolver, id)?;
        for entry in &entries {
            let config = config_label(entry.config)?;
            match &entry.value {
                EntryKind::Complex { parent, items } => {
                    if style && targets.contains(parent) {
                        hits.push(ReferenceHit {
                            configuration: config.clone(),
                            source_type: "style".to_string(),
                            source_name: source_name.clone(),
                            source_id: Some(hex_id(id)),
                            location: "parent".to_string(),
                            reference: resolver.label(*parent, "@")?,
                        });
                    }
                    for item in items {
                        let Some(item_kind) = Kind::of(item.value) else { continue };
                        if !matches!(item_kind, Kind::Reference | Kind::DynamicReference) || !targets.contains(&item.value.data) {
                            continue;
                        }
                        let member = if style {
                            match table.exists(item.name_id).then(|| table.name(item.name_id)).transpose()?.flatten() {
                                Some(name) => name,
                                None => hex_id(item.name_id),
                            }
                        } else {
                            format!("item[{}]", hex_id(item.name_id))
                        };
                        hits.push(ReferenceHit {
                            configuration: config.clone(),
                            source_type: if style { "style".to_string() } else { kind.clone().unwrap_or_else(|| "resource".to_string()) },
                            source_name: source_name.clone(),
                            source_id: Some(hex_id(id)),
                            location: if style { format!("item {member}") } else { format!("bag {member}") },
                            reference: resolver.label(item.value.data, "@")?,
                        });
                    }
                }
                EntryKind::Scalar(value) => {
                    let Some(value_kind) = Kind::of(*value) else { continue };
                    if !matches!(value_kind, Kind::Reference | Kind::DynamicReference) || !targets.contains(&value.data) {
                        continue;
                    }
                    hits.push(ReferenceHit {
                        configuration: config,
                        source_type: kind.clone().unwrap_or_else(|| "resource".to_string()),
                        source_name: source_name.clone(),
                        source_id: Some(hex_id(id)),
                        location: "value".to_string(),
                        reference: resolver.label(value.data, "@")?,
                    });
                }
            }
        }
    }
    Ok(())
}

/// A zip entry a resource table points at: the entries (resource id, configuration) using it.
struct ResFile {
    users: Vec<(u32, String)>,
}

/// `scanXmlReferences`: binary XML files the table references, scanned for attribute references.
fn scan_xml_references(
    resolver: &Resolver<'_>,
    path: &Path,
    targets: &HashSet<u32>,
    hits: &mut Vec<ReferenceHit>,
) -> R<(usize, usize)> {
    let table = resolver.table;
    // Scalar string entries of types that can hold files, by string index.
    let mut by_string: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    for id in table.all_resource_ids() {
        let entries = table.entries(id)?;
        if entries.is_empty() {
            continue;
        }
        let kind = resolver.type_name(id)?;
        if kind.as_deref() == Some("string") {
            continue;
        }
        for entry in entries {
            let Some(value) = entry.scalar() else { continue };
            if Kind::of(value) == Some(Kind::String) {
                by_string.entry(value.data).or_default().push((id, config_label(entry.config)?));
            }
        }
    }
    let mut by_text: HashMap<String, Vec<u32>> = HashMap::new();
    for &index in by_string.keys() {
        if let Some(text) = table.string_plain(index)? {
            by_text.entry(text).or_default().push(index);
        }
    }

    let mut archive = zip::ZipArchive::new(File::open(path).map_err(|_| malformed("unexpected table layout"))?).map_err(|_| malformed("unexpected table layout"))?;
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    for position in 0..archive.len() {
        let name = archive.name_for_index(position).ok_or_else(|| malformed("unexpected table layout"))?.to_string();
        let Some(indexes) = by_text.get(&name) else { continue };
        for index in indexes {
            let file = ResFile { users: by_string[index].clone() };
            if !name.to_lowercase().ends_with(".xml") {
                continue;
            }
            let mut bytes = Vec::new();
            archive.by_index(position).map_err(|_| malformed("unexpected table layout"))?.read_to_end(&mut bytes).map_err(|_| malformed("unexpected table layout"))?;
            let binary = bytes.len() >= 8 && bytes[0] == 3 && bytes[1] == 0 && bytes[2] == 8 && bytes[3] == 0;
            if !binary {
                skipped += 1;
                continue;
            }
            let Ok(document) = AxmlDocument::parse(&bytes) else {
                skipped += 1;
                continue;
            };
            scanned += 1;
            scan_document(resolver, &document, &name, &file, targets, hits)?;
        }
    }
    Ok((scanned, skipped))
}

fn scan_document(
    resolver: &Resolver<'_>,
    document: &AxmlDocument,
    file_name: &str,
    file: &ResFile,
    targets: &HashSet<u32>,
    hits: &mut Vec<ReferenceHit>,
) -> R<()> {
    let source_id = file.users.first().map(|(id, _)| hex_id(*id));
    let mut configurations: Vec<String> = Vec::new();
    for (_, label) in &file.users {
        if !configurations.contains(label) {
            configurations.push(label.clone());
        }
    }
    if configurations.is_empty() {
        configurations.push("()".to_string());
    }
    let mut prefixes: Vec<(u32, Option<u32>)> = Vec::new();
    for event in document.events() {
        match event {
            AxmlEvent::StartNamespace { prefix, uri, .. } => prefixes.push((*uri, *prefix)),
            AxmlEvent::EndNamespace { uri, .. } => {
                if let Some(at) = prefixes.iter().rposition(|(candidate, _)| candidate == uri) {
                    prefixes.remove(at);
                }
            }
            AxmlEvent::StartElement { name, attributes, .. } => {
                let element_name = document.string(*name).map(|name| name.into_owned()).unwrap_or_default();
                for attribute in attributes {
                    let value = attribute.value();
                    let Some(kind) = Kind::of(ResValue::new(value.kind, value.data)) else { continue };
                    if !matches!(kind, Kind::Reference | Kind::DynamicReference) || !targets.contains(&value.data) {
                        continue;
                    }
                    let prefix = attribute.namespace().and_then(|uri| {
                        prefixes.iter().find(|(candidate, _)| *candidate == uri).and_then(|(_, prefix)| *prefix)
                    });
                    let prefix = prefix.and_then(|index| document.string(index)).map(|text| text.into_owned());
                    let attribute_name = document.string(attribute.name()).map(|n| n.into_owned()).unwrap_or_default();
                    let full_name = match prefix.filter(|prefix| !prefix.is_empty()) {
                        Some(prefix) => format!("{prefix}:{attribute_name}"),
                        None => attribute_name,
                    };
                    let location = if element_name.is_empty() {
                        format!("attribute {full_name}")
                    } else {
                        format!("{element_name}/@{full_name}")
                    };
                    let reference = resolver.label(value.data, "@")?;
                    for configuration in &configurations {
                        hits.push(ReferenceHit {
                            configuration: configuration.clone(),
                            source_type: "xml".to_string(),
                            source_name: file_name.to_string(),
                            source_id: source_id.clone(),
                            location: location.clone(),
                            reference: reference.clone(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Value search.
// ---------------------------------------------------------------------------------------------

pub struct ValueMatch {
    pub id: u32,
    pub kind: String,
    pub name: String,
    pub package: String,
    pub configuration: String,
    pub value: String,
    pub reference: Option<String>,
    pub resolved_value: Option<String>,
    pub attribute: Option<String>,
}

/// `normalizeComparableValue`.
fn normalize_comparable_value(value: &str) -> String {
    let normalized = value.trim();
    let hex_digits = |text: &str, count: usize| text.len() == count && text.chars().all(|c| c.is_ascii_hexdigit());
    match normalized.strip_prefix('#') {
        Some(rest) if hex_digits(rest, 6) => format!("#ff{rest}").to_lowercase(),
        Some(rest) if hex_digits(rest, 8) => normalized.to_lowercase(),
        _ => value.to_string(),
    }
}

fn search_operation(ctx: &Ctx, apk: &str, value: &str, type_filter: Option<&str>) -> CommandResult {
    let matches = search_resolved_values(ctx, apk, value, type_filter, false)?;
    let structured = json!({
        "operation": "search",
        "apk": apk,
        "query": value,
        "matches": matches.iter().map(|m| {
            let mut map = Map::new();
            map.insert("hex_id".into(), json!(hex_id(m.id)));
            map.insert("id".into(), json!(m.id as i32));
            map.insert("type".into(), json!(m.kind));
            map.insert("name".into(), json!(m.name));
            map.insert("package".into(), json!(m.package));
            map.insert("configuration".into(), json!(m.configuration));
            map.insert("value".into(), json!(m.value));
            map.insert("reference".into(), json!(m.reference));
            map.insert("resolved_value".into(), json!(m.resolved_value));
            if let Some(attribute) = &m.attribute {
                map.insert("attribute".into(), json!(attribute));
            }
            Value::Object(map)
        }).collect::<Vec<_>>(),
    });
    let compact = if matches.is_empty() {
        "NO_MATCH".to_string()
    } else {
        matches
            .iter()
            .map(|m| {
                let mut line = format!("{} {}/{} {} = {}", hex_id(m.id), m.kind, m.name, m.configuration, m.value);
                if let (Some(_), Some(resolved)) = (&m.reference, &m.resolved_value) {
                    line.push_str(&format!(" -> {resolved}"));
                }
                line
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(DispatchResult::new(structured, compact))
}

/// `searchResolvedValues`: resources whose resolved value equals `value` in some configuration.
pub fn search_resolved_values(
    ctx: &Ctx,
    apk: &str,
    value: &str,
    type_filter: Option<&str>,
    include_style_items: bool,
) -> R<Vec<ValueMatch>> {
    validate_detail_query(value)?;
    if type_filter.is_some_and(|kind| kind.trim().is_empty()) {
        return Err(invalid_argument(
            "type must be a non-empty string when provided.",
            "Omit type or provide a resource type such as color, drawable, or string.",
        ));
    }
    let expected = normalize_comparable_value(value);
    let table = load_table(ctx, apk)?;
    let resolver = Resolver::new(&table);
    let mut matches: Vec<ValueMatch> = Vec::new();
    for id in table.all_resource_ids() {
        let kind = resolver.type_name(id)?;
        if let Some(requested) = type_filter {
            if !kind.as_deref().is_some_and(|kind| equals_ignore_case(requested, kind)) {
                continue;
            }
        }
        let Some(name) = table.name(id)? else { continue };
        for entry in table.entries(id)? {
            let config = entry.config;
            match &entry.value {
                EntryKind::Complex { items, .. } => {
                    if !include_style_items || !is_style_entry(&resolver, id)? {
                        continue;
                    }
                    for item in items {
                        let rendered = resolver.render_map_item(*item, config, entry.owner)?;
                        let resolved = rendered.resolved_value.clone().unwrap_or_else(|| rendered.value.clone());
                        if normalize_comparable_value(&resolved) != expected {
                            continue;
                        }
                        let attribute = if table.exists(item.name_id) {
                            match table.name(item.name_id)? {
                                Some(name) => name,
                                None => unknown_name(&resolver, item.name_id)?,
                            }
                        } else {
                            unknown_name(&resolver, item.name_id)?
                        };
                        matches.push(ValueMatch {
                            id,
                            kind: kind.clone().unwrap_or_default(),
                            name: name.clone(),
                            package: table.package_name_of(id),
                            configuration: config_label(config)?,
                            value: rendered.value,
                            reference: rendered.reference,
                            resolved_value: rendered.resolved_value,
                            attribute: Some(attribute),
                        });
                    }
                }
                EntryKind::Scalar(item) => {
                    let rendered = resolver.render_value(*item, config, entry.owner)?;
                    let resolved = rendered.resolved_value.clone().unwrap_or_else(|| rendered.value.clone());
                    if normalize_comparable_value(&resolved) != expected {
                        continue;
                    }
                    matches.push(ValueMatch {
                        id,
                        kind: kind.clone().unwrap_or_default(),
                        name: name.clone(),
                        package: table.package_name_of(id),
                        configuration: config_label(config)?,
                        value: rendered.value,
                        reference: rendered.reference,
                        resolved_value: rendered.resolved_value,
                        attribute: None,
                    });
                }
            }
        }
    }
    matches.sort_by(|a, b| {
        (a.id as i32)
            .cmp(&(b.id as i32))
            .then_with(|| cmp_utf16(&a.configuration, &b.configuration))
            .then_with(|| match (&a.attribute, &b.attribute) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(a), Some(b)) => cmp_utf16(a, b),
            })
    });
    Ok(matches)
}
