// Copyright (C) 2026 Cossale and Reseam contributors. AGPL-3.0-or-later; see NOTICE.

//! `find_text`: from text seen in an app's UI to the code that shows it.
//!
//! The chain is: `string` resources whose value matches, the compiled XML files whose attributes
//! reference those ids (with the element's `android:id`), the methods that load those ids (and the
//! id of the containing layout or menu) as integer literals, and the methods whose `const-string`
//! contains the text. Native only; there is no JVM counterpart.
//!
//! Only `string` entries are searched. `plurals` and `array` entries are complex map entries, which
//! reseam's `StringEntries` index does not cover, so they are skipped.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

use reseam_apk::axml::{AxmlDocument, AxmlEvent};
use reseam_apk::resources::{ResourceTable, StringEntries};
use reseam_apk::ResValue;
use reseam_dex::StringIdx;
use serde_json::{Value, json};

use super::anchor_index::{self, Site};
use super::arsc::{self, ResTable};
use crate::server::Ctx;
use crate::server::apk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};

const DEFAULT_LIMIT: i32 = 20;
const MAX_LIMIT: i32 = 500;
const SITES_PER_ID: usize = 10;
const ARSC: &str = "resources.arsc";
const ANDROID_ID_ATTR: u32 = 0x0101_00d0;
const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";
const MAX_SHOWN_CHARS: usize = 120;

// ---------------------------------------------------------------------------------------------
// Archive access: a file on disk, or an APK nested in a container (APKM, XAPK, APKS).

enum Zip {
    File(zip::ZipArchive<File>),
    Mem(zip::ZipArchive<Cursor<Vec<u8>>>),
}

fn drain(mut entry: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    entry.read_to_end(&mut out).ok()?;
    Some(out)
}

impl Zip {
    fn len(&self) -> usize {
        match self {
            Zip::File(z) => z.len(),
            Zip::Mem(z) => z.len(),
        }
    }

    fn name_at(&mut self, index: usize) -> Option<String> {
        match self {
            Zip::File(z) => z.by_index_raw(index).ok().map(|e| e.name().to_string()),
            Zip::Mem(z) => z.by_index_raw(index).ok().map(|e| e.name().to_string()),
        }
    }

    fn read_index(&mut self, index: usize) -> Option<Vec<u8>> {
        match self {
            Zip::File(z) => drain(z.by_index(index).ok()?),
            Zip::Mem(z) => drain(z.by_index(index).ok()?),
        }
    }

    fn read_name(&mut self, name: &str) -> Option<Vec<u8>> {
        match self {
            Zip::File(z) => drain(z.by_name(name).ok()?),
            Zip::Mem(z) => drain(z.by_name(name).ok()?),
        }
    }

    fn names(&mut self) -> Vec<String> {
        (0..self.len()).filter_map(|i| self.name_at(i)).collect()
    }
}

fn read_failed(apk: &str, detail: &str) -> Failure {
    Failure::new(
        "RESOURCES_UNREADABLE",
        format!("Could not read resources of '{apk}': {detail}"),
        "Check that the path is an APK or split container.",
    )
}

/// The archive that holds `resources.arsc`, and the nested entry name when it is in a container.
fn open_resource_zip(path: &Path, apk: &str) -> Result<(Zip, Option<String>), Failure> {
    let file = File::open(path).map_err(|e| read_failed(apk, &e.to_string()))?;
    let mut outer = zip::ZipArchive::new(file).map(Zip::File).map_err(|e| read_failed(apk, &e.to_string()))?;
    let names = outer.names();
    if names.iter().any(|n| n == ARSC) {
        return Ok((outer, None));
    }
    // A split container: take the base APK (`base.apk`, else the first non-config `.apk`).
    let inner = names
        .iter()
        .find(|n| n.as_str() == "base.apk")
        .or_else(|| names.iter().find(|n| n.ends_with(".apk") && !n.contains("split_config")))
        .or_else(|| names.iter().find(|n| n.ends_with(".apk")))
        .cloned();
    let Some(inner) = inner else {
        return Err(Failure::new(
            "NO_RESOURCES",
            format!("'{apk}' has no resources.arsc and no nested APK."),
            "Pass an APK that contains resources.arsc, or a split container with a base APK.",
        ));
    };
    let bytes = outer.read_name(&inner).ok_or_else(|| read_failed(apk, &format!("cannot read {inner}")))?;
    let zip = zip::ZipArchive::new(Cursor::new(bytes)).map(Zip::Mem).map_err(|e| read_failed(apk, &e.to_string()))?;
    Ok((zip, Some(inner)))
}

// ---------------------------------------------------------------------------------------------
// The per-APK resource index.

#[derive(Clone, Copy)]
struct ResIndex<'a> {
    table: &'a ResourceTable,
    entries: &'a StringEntries,
}

/// The string index of a table parsed by the shared `arsc` layer.
fn index_of(res: &ResTable) -> Result<ResIndex<'_>, String> {
    let entries = res.string_entries().map_err(str::to_string)?;
    Ok(ResIndex { table: &res.table, entries })
}

// ---------------------------------------------------------------------------------------------
// Matching.

struct Matcher {
    needle: String,
    lowered: String,
    exact: bool,
}

impl Matcher {
    fn new(text: &str, exact: bool) -> Self {
        Self { needle: text.to_string(), lowered: text.to_lowercase(), exact }
    }

    fn accepts(&self, candidate: &str) -> bool {
        if self.exact {
            return candidate == self.needle;
        }
        if candidate.is_ascii() && self.lowered.is_ascii() {
            let pin = self.lowered.as_bytes();
            return candidate
                .as_bytes()
                .windows(pin.len())
                .any(|w| w.iter().zip(pin).all(|(a, b)| a.to_ascii_lowercase() == *b));
        }
        candidate.to_lowercase().contains(&self.lowered)
    }
}

struct StringHit {
    res_id: u32,
    name: String,
    /// The text that matched, and the qualifiers of the config holding it.
    matched: String,
    matched_config: String,
    default_value: Option<String>,
    configs: usize,
}

fn type_and_name(table: &ResourceTable, res_id: u32) -> Option<(String, String)> {
    let name = table.resource_name(res_id).ok()??;
    Some((name.type_name, name.entry))
}

fn find_string_hits(index: &ResIndex<'_>, matcher: &Matcher) -> Vec<StringHit> {
    let pool = index.table.global_strings();
    let mut by_id: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for (i, text) in pool.iter().enumerate() {
        let Ok(text) = text else { continue };
        if !matcher.accepts(&text) {
            continue;
        }
        for usage in index.entries.get(i as u32) {
            let is_string = type_and_name(&index.table, usage.res_id).is_some_and(|(t, _)| t == "string");
            if !is_string {
                continue;
            }
            let slot = by_id.entry(usage.res_id).or_insert_with(|| (text.to_string(), usage.qualifiers.clone()));
            // Prefer the default config as the matched one.
            if usage.qualifiers.is_empty() && !slot.1.is_empty() {
                *slot = (text.to_string(), String::new());
            }
        }
    }
    let mut hits = Vec::new();
    for (res_id, (matched, matched_config)) in by_id {
        let Some((_, name)) = type_and_name(&index.table, res_id) else { continue };
        let mut default_value = None;
        let mut configs = 0;
        for item in index.table.values(res_id) {
            let Ok((res_type, value)) = item else { continue };
            configs += 1;
            if res_type.is_default_config() && value.kind == ResValue::STRING {
                default_value = pool.get(value.data).ok().flatten().map(|s| s.into_owned());
            }
        }
        hits.push(StringHit { res_id, name, matched, matched_config, default_value, configs });
    }
    // Exact (case-sensitive) default value first, then shorter values, then name.
    hits.sort_by(|a, b| {
        let not_exact = |h: &StringHit| h.default_value.as_deref() != Some(matcher.needle.as_str());
        not_exact(a)
            .cmp(&not_exact(b))
            .then(a.matched.chars().count().cmp(&b.matched.chars().count()))
            .then_with(|| a.name.cmp(&b.name))
    });
    hits
}

// ---------------------------------------------------------------------------------------------
// XML scan.

struct XmlUse {
    file: String,
    tag: String,
    attr: String,
    string_id: u32,
    view_id: Option<u32>,
}

/// Compiled XML files under `res/` with a reference to any of `ids`.
fn scan_xml(zip: &mut Zip, ids: &HashSet<u32>) -> Vec<XmlUse> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut tops = [false; 256];
    for id in ids {
        tops[(id >> 24) as usize] = true;
    }
    let mut uses = Vec::new();
    for index in 0..zip.len() {
        let Some(name) = zip.name_at(index) else { continue };
        if !(name.starts_with("res/") && name.ends_with(".xml")) {
            continue;
        }
        let Some(bytes) = zip.read_index(index) else { continue };
        if !mentions_reference(&bytes, ids, &tops) {
            continue;
        }
        let Ok(document) = AxmlDocument::parse(&bytes) else { continue };
        scan_document(&document, &name, ids, &mut uses);
    }
    uses
}

/// A cheap prefilter: a reference value is encoded as type byte 1 and the id, little endian.
fn mentions_reference(bytes: &[u8], ids: &HashSet<u32>, tops: &[bool; 256]) -> bool {
    bytes
        .windows(5)
        .any(|w| w[0] == 1 && tops[w[4] as usize] && ids.contains(&u32::from_le_bytes([w[1], w[2], w[3], w[4]])))
}

fn scan_document(document: &AxmlDocument, file: &str, ids: &HashSet<u32>, uses: &mut Vec<XmlUse>) {
    let text = |index: u32| document.string(index).map(|s| s.into_owned()).unwrap_or_default();
    for event in document.events() {
        let AxmlEvent::StartElement { name, attributes, .. } = event else { continue };
        let referenced: Vec<_> = attributes
            .iter()
            .filter(|a| a.value().kind == ResValue::REFERENCE && ids.contains(&a.value().data))
            .collect();
        if referenced.is_empty() {
            continue;
        }
        let view_id = attributes
            .iter()
            .find(|a| {
                document.resource_id_for(a.name()) == Some(ANDROID_ID_ATTR) && a.value().kind == ResValue::REFERENCE
            })
            .map(|a| a.value().data);
        for attribute in referenced {
            let prefix = match attribute.namespace().map(&text) {
                Some(uri) if uri == ANDROID_NS => "android:",
                Some(uri) if uri.ends_with("res-auto") => "app:",
                _ => "",
            };
            uses.push(XmlUse {
                file: file.to_string(),
                tag: text(*name),
                attr: format!("{prefix}{}", text(attribute.name())),
                string_id: attribute.value().data,
                view_id,
            });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Code sites.

struct Sites {
    total: usize,
    shown: Vec<(String, u32)>,
}

fn descriptor(site: &Site) -> String {
    format!("{}->{}", site.class_type, site.signature)
}

fn sites_by_value(sites: &[Site]) -> HashMap<i64, Sites> {
    let mut seen: HashSet<(i64, String, u32)> = HashSet::new();
    let mut out: HashMap<i64, Sites> = HashMap::new();
    for site in sites {
        let method = descriptor(site);
        if !seen.insert((site.value, method.clone(), site.index)) {
            continue;
        }
        let entry = out.entry(site.value).or_insert(Sites { total: 0, shown: Vec::new() });
        entry.total += 1;
        if entry.shown.len() < SITES_PER_ID {
            entry.shown.push((method, site.index));
        }
    }
    out
}

fn truncate(text: &str) -> String {
    let flat = text.replace('\n', "\\n");
    if flat.chars().count() > MAX_SHOWN_CHARS {
        let cut: String = flat.chars().take(MAX_SHOWN_CHARS).collect();
        format!("{cut}...")
    } else {
        flat
    }
}

// ---------------------------------------------------------------------------------------------
// The command.

#[derive(Clone)]
struct Container {
    kind: String,
    name: String,
    res_id: u32,
}

struct UseReport {
    xml: XmlUse,
    view: Option<(String, u32)>,
    container: Vec<Container>,
}

struct HitReport {
    hit: StringHit,
    uses: Vec<UseReport>,
}

pub fn find_text(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk_arg = args.required_string(&["apk"])?;
    let text = args.required_string(&["text"])?;
    if text.trim().is_empty() {
        return Err(Failure::invalid_argument("text must not be blank."));
    }
    let exact = args.boolean("exact", false)?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Failure::invalid_argument(format!("limit must be between 1 and {MAX_LIMIT}.")));
    }
    let limit = limit as usize;
    let matcher = Matcher::new(&text, exact);
    let path = apk::resolve(&apk_arg)?;

    let mut notes: Vec<String> = Vec::new();
    // DEX is absent in a no-DEX split, which still has resources to search.
    let loaded = match ctx.repo.load(&apk_arg) {
        Ok(loaded) => Some(loaded),
        Err(failure) if failure.code == "NO_DEX" => {
            notes.push("no DEX at the top level (split container?): code and dex-string search skipped".into());
            None
        }
        Err(failure) => return Err(failure),
    };

    let (mut zip, nested) = open_resource_zip(&path, &apk_arg)?;
    if let Some(inner) = &nested {
        notes.push(format!("resources read from {inner} inside the container; other splits are not searched"));
    }
    // One parse of resources.arsc per APK, shared with `res` and `color` through `arsc::res_table`.
    let cached;
    let local;
    let res: Result<&ResTable, String> = match (&loaded, &nested) {
        (Some(loaded), None) => {
            cached = arsc::res_table(loaded);
            match &*cached {
                Ok(Some(table)) => Ok(table),
                Ok(None) => Err("resources.arsc is unreadable".to_string()),
                Err(detail) => Err(detail.clone()),
            }
        }
        _ => {
            local = zip
                .read_name(ARSC)
                .ok_or_else(|| "resources.arsc is unreadable".to_string())
                .and_then(|bytes| ResTable::parse(bytes, None));
            local.as_ref().map_err(Clone::clone)
        }
    };
    let index = res.and_then(index_of);
    let index = match index {
        Ok(index) => Some(index),
        Err(detail) => {
            notes.push(format!("string resources unavailable: {detail}"));
            None
        }
    };

    let mut all_hits = index.map(|i| find_string_hits(&i, &matcher)).unwrap_or_default();
    let total_hits = all_hits.len();
    all_hits.truncate(limit);

    let hit_ids: HashSet<u32> = all_hits.iter().map(|h| h.res_id).collect();
    let xml_uses = if index.is_some() { scan_xml(&mut zip, &hit_ids) } else { Vec::new() };

    let mut reports: Vec<HitReport> = all_hits.into_iter().map(|hit| HitReport { hit, uses: Vec::new() }).collect();
    if let Some(index) = index {
        let wanted_paths: HashSet<String> = xml_uses.iter().map(|u| u.file.clone()).collect();
        let containers = containers_for(&index, &wanted_paths);
        for usage in xml_uses {
            let view = usage.view_id.and_then(|id| type_and_name(&index.table, id).map(|(_, name)| (name, id)));
            let container = containers.get(usage.file.as_str()).cloned().unwrap_or_default();
            if let Some(report) = reports.iter_mut().find(|r| r.hit.res_id == usage.string_id) {
                report.uses.push(UseReport { xml: usage, view, container });
            }
        }
    }

    let mut by_value: HashMap<i64, Sites> = HashMap::new();
    let mut dex_sites: Vec<(Site, String)> = Vec::new();
    if let Some(loaded) = &loaded {
        let mut values: HashSet<i64> = HashSet::new();
        for report in &reports {
            values.insert(i64::from(report.hit.res_id));
            for usage in &report.uses {
                values.extend(usage.view.iter().map(|(_, id)| i64::from(*id)));
                values.extend(usage.container.iter().map(|c| i64::from(c.res_id)));
            }
        }
        if !values.is_empty() {
            let mut values: Vec<i64> = values.into_iter().collect();
            values.sort_unstable();
            by_value = sites_by_value(&anchor_index::search_literals(loaded, &values)?);
        }
        for site in anchor_index::search_string_set(loaded, |s| matcher.accepts(s))? {
            let string = loaded.entries[site.entry].dex.strings().get(StringIdx(site.value as u32)).into_owned();
            dex_sites.push((site, string));
        }
    }

    Ok(render(&text, exact, limit, total_hits, &reports, &by_value, &dex_sites, &notes))
}

/// For each XML path, the resources (layout, menu, ...) whose value is that file.
fn containers_for(index: &ResIndex<'_>, paths: &HashSet<String>) -> HashMap<String, Vec<Container>> {
    let mut out: HashMap<String, Vec<Container>> = HashMap::new();
    if paths.is_empty() {
        return out;
    }
    for (i, text) in index.table.global_strings().iter().enumerate() {
        let Ok(text) = text else { continue };
        if !text.starts_with("res/") {
            continue;
        }
        let Some(path) = paths.get(text.as_ref() as &str) else { continue };
        for usage in index.entries.get(i as u32) {
            if let Some((kind, name)) = type_and_name(&index.table, usage.res_id) {
                out.entry(path.clone()).or_default().push(Container { kind, name, res_id: usage.res_id });
            }
        }
    }
    out
}

fn hex(id: u32) -> String {
    format!("0x{id:08x}")
}

fn site_lines(prefix: &str, label: &str, sites: Option<&Sites>, out: &mut String) {
    let Some(sites) = sites else { return };
    for (descriptor, index) in &sites.shown {
        out.push_str(&format!("{prefix}{label}  {descriptor}  [{index}]\n"));
    }
    if sites.total > sites.shown.len() {
        out.push_str(&format!("{prefix}... {} more\n", sites.total - sites.shown.len()));
    }
}

fn sites_json(sites: Option<&Sites>) -> Value {
    let Some(sites) = sites else { return json!({"total": 0, "sites": []}) };
    json!({
        "total": sites.total,
        "sites": sites.shown.iter().map(|(d, i)| json!({"method": d, "index": i})).collect::<Vec<_>>(),
    })
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

#[allow(clippy::too_many_arguments)]
fn render(
    text: &str,
    exact: bool,
    limit: usize,
    total_hits: usize,
    reports: &[HitReport],
    by_value: &HashMap<i64, Sites>,
    dex_sites: &[(Site, String)],
    notes: &[String],
) -> DispatchResult {
    let xml_uses: usize = reports.iter().map(|r| r.uses.len()).sum();
    let methods: HashSet<&str> =
        by_value.values().flat_map(|sites| sites.shown.iter().map(|(d, _)| d.as_str())).collect();
    let summary = format!(
        "{}, {}, {}, {}",
        plural(total_hits, "string resource", "string resources"),
        plural(xml_uses, "xml use", "xml uses"),
        plural(methods.len(), "method", "methods"),
        plural(dex_sites.len(), "dex string", "dex strings"),
    );

    let mut out = String::new();
    out.push_str(&summary);
    out.push('\n');
    let mut structured_hits = Vec::new();
    for report in reports {
        let hit = &report.hit;
        let shown = hit.default_value.as_deref().unwrap_or(&hit.matched);
        out.push_str(&format!(
            "\n@string/{}  {}  \"{}\"  {}\n",
            hit.name,
            hex(hit.res_id),
            truncate(shown),
            plural(hit.configs, "config", "configs"),
        ));
        if hit.default_value.as_deref() != Some(hit.matched.as_str()) && !hit.matched_config.is_empty() {
            out.push_str(&format!("  matched in {}: \"{}\"\n", hit.matched_config, truncate(&hit.matched)));
        }
        let loads = by_value.get(&i64::from(hit.res_id));
        site_lines("  ", &format!("loads @string/{}", hit.name), loads, &mut out);

        let mut inflated_files: HashSet<&str> = HashSet::new();
        let mut uses_json = Vec::new();
        for usage in &report.uses {
            let kind = usage.container.first().map_or("xml", |c| c.kind.as_str());
            let view = usage.view.as_ref().map_or(String::new(), |(n, id)| format!(" @id/{n} {}", hex(*id)));
            out.push_str(&format!("  {kind} {}  {}{view}  ({})\n", usage.xml.file, usage.xml.tag, usage.xml.attr));
            let view_sites = usage.view.as_ref().and_then(|(_, id)| by_value.get(&i64::from(*id)));
            if let Some((name, _)) = &usage.view {
                site_lines("    ", &format!("loads @id/{name}"), view_sites, &mut out);
            }
            let first_of_file = inflated_files.insert(usage.xml.file.as_str());
            let mut containers_json = Vec::new();
            for container in &usage.container {
                let sites = by_value.get(&i64::from(container.res_id));
                if first_of_file {
                    let label = if matches!(container.kind.as_str(), "layout" | "menu") {
                        format!("inflates {}/{}", container.kind, container.name)
                    } else {
                        format!("loads @{}/{}", container.kind, container.name)
                    };
                    site_lines("    ", &label, sites, &mut out);
                }
                containers_json.push(json!({
                    "resource": format!("@{}/{}", container.kind, container.name),
                    "id": hex(container.res_id),
                    "code": sites_json(sites),
                }));
            }
            uses_json.push(json!({
                "file": usage.xml.file,
                "tag": usage.xml.tag,
                "attribute": usage.xml.attr,
                "view_id": usage.view.as_ref().map(|(n, id)| {
                    json!({"name": format!("@id/{n}"), "id": hex(*id), "code": sites_json(view_sites)})
                }),
                "containers": containers_json,
            }));
        }
        structured_hits.push(json!({
            "resource": format!("@string/{}", hit.name),
            "id": hex(hit.res_id),
            "value": hit.default_value,
            "matched_value": hit.matched,
            "matched_config": hit.matched_config,
            "configs": hit.configs,
            "code": sites_json(loads),
            "xml_uses": uses_json,
        }));
    }
    if total_hits > reports.len() {
        out.push_str(&format!(
            "\n... {} more string resources (raise --limit, currently {limit})\n",
            total_hits - reports.len()
        ));
    }

    let mut dex_json = Vec::new();
    if !dex_sites.is_empty() {
        out.push_str("\ndex strings\n");
        for (site, string) in dex_sites.iter().take(limit) {
            out.push_str(&format!("  {}  [{}]  \"{}\"\n", descriptor(site), site.index, truncate(string)));
            dex_json.push(json!({"method": descriptor(site), "index": site.index, "string": string}));
        }
        if dex_sites.len() > limit {
            out.push_str(&format!("  ... {} more\n", dex_sites.len() - limit));
        }
    }

    if total_hits == 0 && dex_sites.is_empty() {
        out.push_str(&format!(
            "\nNo match for \"{}\".{} The text may come from the server, be built at runtime, \
             live in another split or locale, or differ in whitespace; try a shorter fragment.\n",
            truncate(text),
            if exact { " Try dropping --exact for a case-insensitive substring match." } else { "" },
        ));
    }
    for note in notes {
        out.push_str(&format!("note: {note}\n"));
    }

    let structured = json!({
        "text": text,
        "exact": exact,
        "summary": {
            "string_resources": total_hits,
            "xml_uses": xml_uses,
            "methods": methods.len(),
            "dex_strings": dex_sites.len(),
        },
        "string_resources": structured_hits,
        "more_string_resources": total_hits.saturating_sub(reports.len()),
        "dex_strings": dex_json,
        "more_dex_strings": dex_sites.len().saturating_sub(limit),
        "notes": notes,
    });
    DispatchResult::new(structured, out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substring_is_case_insensitive_and_exact_is_not() {
        let loose = Matcher::new("Upgrade", false);
        assert!(loose.accepts("Get UPGRADE now"));
        assert!(!loose.accepts("Downgrade"));
        assert!(!loose.accepts("Up"));
        let exact = Matcher::new("Upgrade", true);
        assert!(exact.accepts("Upgrade"));
        assert!(!exact.accepts("upgrade"));
        assert!(Matcher::new("ÉCOLE", false).accepts("l'école"));
    }

    #[test]
    fn prefilter_finds_little_endian_references() {
        let ids: HashSet<u32> = [0x7f13_01a4].into_iter().collect();
        let mut tops = [false; 256];
        tops[0x7f] = true;
        assert!(mentions_reference(&[9, 9, 1, 0xa4, 0x01, 0x13, 0x7f, 0], &ids, &tops));
        assert!(!mentions_reference(&[9, 9, 2, 0xa4, 0x01, 0x13, 0x7f, 0], &ids, &tops));
    }

    #[test]
    fn caps_sites_and_dedups() {
        let site = |index| Site { class_type: "La;".into(), signature: "m()V".into(), index, entry: 0, value: 7 };
        let mut sites: Vec<Site> = (0..15).map(site).collect();
        sites.push(site(0));
        let grouped = sites_by_value(&sites);
        assert_eq!(grouped[&7].total, 15);
        assert_eq!(grouped[&7].shown.len(), SITES_PER_ID);
    }

    #[test]
    fn plural_forms() {
        assert_eq!(plural(1, "method", "methods"), "1 method");
        assert_eq!(plural(0, "method", "methods"), "0 methods");
    }
}
