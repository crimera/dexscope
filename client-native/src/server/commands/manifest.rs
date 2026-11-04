//! `manifest`: package identity, SDK levels, and components of one APK's `AndroidManifest.xml`.
//!
//! Ports `InspectManifest.kt` and `dispatchManifest` from `DaemonServer.kt`. Only the manifest
//! entry is read from the APK, so DEX is never loaded. The binary XML is read with reseam-apk's
//! `AxmlDocument`. Each accessor mirrors the ARSCLib call the Kotlin code makes: framework
//! attributes are found by resource id, SDK levels accept decimal values only, and
//! `exported` is read as "data is non-zero" whatever the value type.

use std::borrow::Cow;
use std::fmt::Display;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use reseam_apk::axml::{AxmlAttribute, AxmlDocument, AxmlEvent};
use reseam_apk::ResValue;
use serde_json::{Value, json};

mod xml;

use crate::server::Ctx;
use crate::server::apk;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure};
use xml::{Resources, Value as XmlValue, format_value};

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";
const ANDROID_PREFIX: &str = "android";
const MANIFEST_ENTRY: &str = "AndroidManifest.xml";
const ACTION_PREFIX: &str = "android.intent.action.";
const CATEGORY_PREFIX: &str = "android.intent.category.";

/// Framework resource ids, as `AndroidManifestBlock` reads them.
const ID_MIN_SDK_VERSION: u32 = 0x0101_020c;
const ID_VERSION_CODE: u32 = 0x0101_021b;
const ID_VERSION_NAME: u32 = 0x0101_021c;
const ID_TARGET_SDK_VERSION: u32 = 0x0101_0270;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    All,
    Activities,
    Services,
    Receivers,
    Schemes,
    Package,
    Xml,
}

/// The validated request. Borrowed from the arguments, which outlive the selection.
struct Selection<'a> {
    target: Target,
    action: Option<&'a str>,
    scheme: Option<&'a str>,
    query: Option<&'a str>,
}

#[derive(Clone, Default)]
struct Filter {
    actions: Vec<String>,
    categories: Vec<String>,
    schemes: Vec<String>,
    hosts: Vec<String>,
    path_prefixes: Vec<String>,
    mime_types: Vec<String>,
}

struct Component {
    /// `activity`, `activity-alias`, `service`, or `receiver`.
    kind: &'static str,
    name: String,
    exported: Option<bool>,
    permission: Option<String>,
    filters: Vec<Filter>,
    target_activity: Option<String>,
}

struct Manifest {
    package_name: String,
    version_code: Option<i32>,
    version_name: Option<String>,
    min_sdk_version: Option<i32>,
    target_sdk_version: Option<i32>,
    components: Vec<Component>,
    /// The serialized document, for `--xml`.
    xml: Option<String>,
}

/// One attribute, reduced to the fields the ARSCLib accessors read.
struct Attribute {
    /// Namespace URI, when the attribute has one.
    uri: Option<String>,
    /// The namespace prefix in scope for `uri`.
    prefix: Option<String>,
    name: String,
    /// Framework resource id of the name, or 0 when the document has none.
    name_id: u32,
    /// The raw string value (`getValueString`).
    raw: Option<String>,
    kind: u8,
    data: u32,
    /// The pool string at `data`, when the typed value is a string.
    typed: Option<String>,
}

struct Element {
    name: String,
    attributes: Vec<Attribute>,
    children: Vec<Element>,
}

pub fn manifest(_ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let target = if args.boolean("xml", false)? {
        Target::Xml
    } else {
        parse_target(args.optional_string(&["type", "target_type", "targetType"])?.as_deref())?
    };
    let action = args.optional_string(&["action", "action_filter", "actionFilter"])?;
    let scheme = args.optional_string(&["scheme", "scheme_filter", "schemeFilter"])?;
    let query = args.optional_string(&["query"])?;

    let path = apk::resolve(&apk)?;
    let resources = Resources::new(&path);
    let mut manifest = read_manifest(&path, &apk, &resources, target == Target::Xml)?;
    let selection = Selection {
        target,
        action: action.as_deref(),
        scheme: scheme.as_deref(),
        query: query.as_deref(),
    };
    let components = select(std::mem::take(&mut manifest.components), &selection);
    if let Some(xml) = manifest.xml.take() {
        let mut structured = structured_output(&apk, &manifest, &components);
        structured["xml"] = json!(xml);
        return Ok(DispatchResult::new(structured, xml));
    }
    let compact = compact_output(&manifest, &components);
    let structured = structured_output(&apk, &manifest, &components);
    Ok(DispatchResult::new(structured, compact))
}

/// `DaemonServer`'s `parseEnum` for `TargetType`.
fn parse_target(value: Option<&str>) -> Result<Target, Failure> {
    let Some(value) = value else {
        return Ok(Target::All);
    };
    let normalized = value.to_lowercase().replace('-', "_");
    match normalized.as_str() {
        "all" => Ok(Target::All),
        "activities" => Ok(Target::Activities),
        "services" => Ok(Target::Services),
        "receivers" => Ok(Target::Receivers),
        "schemes" => Ok(Target::Schemes),
        "package" => Ok(Target::Package),
        "xml" => Ok(Target::Xml),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("Invalid TargetType value '{value}'."),
            "Use one of: all, activities, services, receivers, schemes, package, xml.",
        )),
    }
}

fn manifest_failure(apk: &str, detail: &str) -> Failure {
    Failure::new(
        "MANIFEST_PARSE_FAILED",
        format!("Could not parse AndroidManifest.xml in APK '{apk}': {detail}"),
        "Replace or re-obtain the APK, then retry the manifest inspection.",
    )
}

/// Reads and interprets the manifest the way `InspectManifest.inspectLocked` does.
fn read_manifest(path: &Path, apk: &str, resources: &Resources, want_xml: bool) -> Result<Manifest, Failure> {
    let Some(bytes) = read_manifest_entry(path, apk)? else {
        return Err(manifest_failure(apk, "AndroidManifest.xml is missing from the APK."));
    };
    let document = AxmlDocument::parse(&bytes)
        .map_err(|e| manifest_failure(apk, &axml_failure_detail(&bytes, &e.to_string())))?;
    let roots = build_tree(&document);
    let manifest = roots
        .iter()
        .find(|element| element.name == "manifest")
        .ok_or_else(|| manifest_failure(apk, "AndroidManifest.xml does not declare a package name."))?;
    let package_name = manifest
        .attribute_by_name("package")
        .and_then(Attribute::string_value)
        .ok_or_else(|| manifest_failure(apk, "AndroidManifest.xml does not declare a package name."))?;

    // ARSCLib serializes the document for every target, which fails without a resource
    // table. The table is only read for `--xml`, and for components whose attributes are
    // resource references.
    if want_xml {
        resources.load().map_err(|e| manifest_failure(apk, &e))?;
    } else {
        resources.exists().map_err(|e| manifest_failure(apk, &e))?;
    }
    let components = match manifest.element("application") {
        Some(application) => extract_components(&package_name, application, resources)?,
        None => Vec::new(),
    };
    Ok(Manifest {
        xml: want_xml
            .then(|| xml::serialize(&document, resources))
            .transpose()
            .map_err(|e| manifest_failure(apk, &e))?,
        version_code: manifest
            .attribute_by_resource_id(ID_VERSION_CODE)
            .and_then(Attribute::decimal_value),
        version_name: manifest
            .attribute_by_resource_id(ID_VERSION_NAME)
            .and_then(Attribute::string_value),
        min_sdk_version: manifest
            .element("uses-sdk")
            .and_then(|uses_sdk| uses_sdk.attribute_by_resource_id(ID_MIN_SDK_VERSION))
            .and_then(Attribute::decimal_value),
        target_sdk_version: manifest
            .element("uses-sdk")
            .and_then(|uses_sdk| uses_sdk.attribute_by_resource_id(ID_TARGET_SDK_VERSION))
            .and_then(Attribute::decimal_value),
        package_name,
        components,
    })
}

/// Reads only the manifest entry. `None` means the APK has no such entry. ARSCLib reports an
/// archive without an end record as "Failed to find end record"; the zip crate's other failures
/// have no ARSCLib text to match, so they carry the zip crate's own message.
fn read_manifest_entry(path: &Path, apk: &str) -> Result<Option<Vec<u8>>, Failure> {
    let file = File::open(path).map_err(|e| manifest_failure(apk, &e.to_string()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| {
        let detail = match e {
            zip::result::ZipError::InvalidArchive(_) | zip::result::ZipError::UnsupportedArchive(_) => {
                "Failed to find end record".to_string()
            }
            other => other.to_string(),
        };
        manifest_failure(apk, &detail)
    })?;
    let mut entry = match archive.by_name(MANIFEST_ENTRY) {
        Ok(entry) => entry,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(e) => return Err(manifest_failure(apk, &e.to_string())),
    };
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes).map_err(|e| manifest_failure(apk, &e.to_string()))?;
    Ok(Some(bytes))
}

/// The text ARSCLib's `IOException` carries for the malformed manifests it rejects at the
/// chunk header; anything else keeps reseam-apk's own message.
fn axml_failure_detail(bytes: &[u8], reseam: &str) -> String {
    if bytes.is_empty() {
        return "java.io.IOException: Not bin xml: BlockReader: Finished: 0".to_string();
    }
    if let Some(size) = bytes.get(4..8).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        && size as usize > bytes.len()
    {
        return format!("java.io.IOException: Higher chunk size: {size}, available = {}", bytes.len());
    }
    reseam.to_string()
}

/// Builds the element tree from the document's event stream. Namespace prefixes are tracked
/// so that each attribute knows the prefix in scope for its URI.
fn build_tree(document: &AxmlDocument) -> Vec<Element> {
    let mut roots = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut namespaces: Vec<(Option<String>, String)> = Vec::new();
    for event in document.events() {
        match event {
            AxmlEvent::StartNamespace { prefix, uri, .. } => {
                namespaces.push((prefix.map(|index| text(document, index)), text(document, *uri)));
            }
            AxmlEvent::EndNamespace { .. } => {
                namespaces.pop();
            }
            AxmlEvent::StartElement { name, attributes, .. } => {
                let attributes = attributes
                    .iter()
                    .map(|attribute| read_attribute(document, &namespaces, attribute))
                    .collect();
                stack.push(Element { name: text(document, *name), attributes, children: Vec::new() });
            }
            AxmlEvent::EndElement { .. } => {
                if let Some(finished) = stack.pop() {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(finished),
                        None => roots.push(finished),
                    }
                }
            }
            _ => {}
        }
    }
    roots
}

fn read_attribute(
    document: &AxmlDocument,
    namespaces: &[(Option<String>, String)],
    attribute: &AxmlAttribute,
) -> Attribute {
    let uri = attribute.namespace().map(|index| text(document, index));
    let prefix = uri.as_ref().and_then(|uri| {
        namespaces
            .iter()
            .rev()
            .find(|(_, declared)| declared == uri)
            .and_then(|(prefix, _)| prefix.clone())
    });
    let typed = (attribute.value().kind == ResValue::STRING).then(|| text(document, attribute.value().data));
    Attribute {
        uri,
        prefix,
        name: text(document, attribute.name()),
        name_id: document.resource_id_for(attribute.name()).unwrap_or(0),
        raw: document
            .attribute_string(attribute)
            .map(Cow::into_owned),
        kind: attribute.value().kind,
        data: attribute.value().data,
        typed,
    }
}

fn text(document: &AxmlDocument, index: u32) -> String {
    document.string(index).map(Cow::into_owned).unwrap_or_default()
}

impl Element {
    fn element(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|child| child.name == name)
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |child| child.name == name)
    }

    /// `searchAttributeByResourceId`: the first attribute whose name has this resource id.
    fn attribute_by_resource_id(&self, id: u32) -> Option<&Attribute> {
        self.attributes.iter().find(|attribute| attribute.name_id == id)
    }

    /// `searchAttributeByName`: an attribute with a resource id wins over a later one without
    /// an id, and the first id-less match is returned as soon as it is seen.
    fn attribute_by_name(&self, name: &str) -> Option<&Attribute> {
        let mut candidate = None;
        for attribute in &self.attributes {
            if attribute.name == name {
                if attribute.name_id != 0 {
                    candidate = Some(attribute);
                } else {
                    return Some(attribute);
                }
            }
        }
        candidate
    }

    /// `searchAttribute(ANDROID_URI, name)`.
    fn android_attribute(&self, name: &str) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.uri.as_deref() == Some(ANDROID_NS) && attribute.name == name)
    }

    /// `InspectManifest.attribute`: the Android-namespace attribute, else any attribute with
    /// the name that is in the Android namespace, has the `android` prefix, or has no prefix.
    fn attribute(&self, name: &str) -> Option<&Attribute> {
        self.android_attribute(name).or_else(|| {
            self.attributes.iter().find(|attribute| {
                attribute.name == name
                    && (attribute.uri.as_deref() == Some(ANDROID_NS)
                        || attribute.prefix.as_deref() == Some(ANDROID_PREFIX)
                        || attribute.prefix.as_deref().is_none_or(str::is_empty))
            })
        })
    }

    /// `InspectManifest.attributeValue`: the raw string, else the decoded value, when non-blank.
    fn attribute_value(&self, name: &str, resources: &Resources) -> Option<String> {
        self.attribute(name).and_then(|attribute| attribute.value_or_decoded(resources))
    }
}

impl Attribute {
    /// `getValueAsString` for a string-typed value. `None` for other value types.
    fn string_value(&self) -> Option<String> {
        (self.kind == ResValue::STRING).then(|| self.typed.clone().unwrap_or_default())
    }

    /// `getManifestAttributeInt`: only decimal values are accepted.
    fn decimal_value(&self) -> Option<i32> {
        (self.kind == ResValue::INT_DEC).then_some(self.data as i32)
    }

    /// `getValueString`, falling back to `decodeValue` when the raw string is blank or missing.
    fn value_or_decoded(&self, resources: &Resources) -> Option<String> {
        if let Some(raw) = self.raw.as_deref().filter(|raw| !raw.trim().is_empty()) {
            return Some(raw.to_string());
        }
        let value = XmlValue { kind: self.kind, data: self.data, attr_id: self.name_id, string: self.typed.as_deref() };
        format_value(&value, resources).ok().filter(|decoded| !decoded.trim().is_empty())
    }
}

fn extract_components(package: &str, application: &Element, resources: &Resources) -> Result<Vec<Component>, Failure> {
    let mut components = Vec::new();
    for element in &application.children {
        let kind = match element.name.as_str() {
            "activity" => "activity",
            "activity-alias" => "activity-alias",
            "service" => "service",
            "receiver" => "receiver",
            _ => continue,
        };
        let Some(raw_name) = element.attribute_value("name", resources) else {
            continue;
        };
        let target_activity = if kind == "activity-alias" {
            element
                .attribute_value("targetActivity", resources)
                .map(|target| full_class_name(package, &target))
        } else {
            None
        };
        let filters = element
            .children_named("intent-filter")
            .map(|filter| extract_filter(filter, resources))
            .collect::<Result<Vec<_>, _>>()?;
        components.push(Component {
            kind,
            name: full_class_name(package, &raw_name),
            exported: element.attribute("exported").map(|attribute| attribute.data != 0),
            permission: element.attribute_value("permission", resources),
            filters,
            target_activity,
        });
    }
    Ok(components)
}

fn extract_filter(element: &Element, resources: &Resources) -> Result<Filter, Failure> {
    let mut filter = Filter::default();
    for child in element.children_named("action") {
        add_unique(&mut filter.actions, child.attribute_value("name", resources));
    }
    for child in element.children_named("category") {
        add_unique(&mut filter.categories, child.attribute_value("name", resources));
    }
    for child in element.children_named("data") {
        add_unique(&mut filter.schemes, child.attribute_value("scheme", resources));
        add_unique(&mut filter.hosts, child.attribute_value("host", resources));
        add_unique(&mut filter.path_prefixes, child.attribute_value("pathPrefix", resources));
        add_unique(&mut filter.mime_types, child.attribute_value("mimeType", resources));
    }
    Ok(filter)
}

fn add_unique(values: &mut Vec<String>, value: Option<String>) {
    if let Some(value) = value
        && !values.contains(&value)
    {
        values.push(value);
    }
}

/// `ARSCLib.fullClassName`: only names that start with '.' are qualified with the package.
fn full_class_name(package: &str, name: &str) -> String {
    if name.starts_with('.') {
        format!("{package}{name}")
    } else {
        name.to_string()
    }
}

/// `InspectManifest.selectComponents`.
fn select(components: Vec<Component>, selection: &Selection) -> Vec<Component> {
    components
        .into_iter()
        .filter_map(|mut component| {
            let target_matches = match selection.target {
                Target::All | Target::Schemes => true,
                Target::Activities => matches!(component.kind, "activity" | "activity-alias"),
                Target::Services => component.kind == "service",
                Target::Receivers => component.kind == "receiver",
                Target::Package | Target::Xml => false,
            };
            if !target_matches {
                return None;
            }

            let component_query_matches = match selection.query {
                None => true,
                Some(query) => component_query_values(&component).any(|value| contains_ignore_case(value, query)),
            };
            let matching: Vec<Filter> = component
                .filters
                .iter()
                .filter(|filter| {
                    let action_matches = selection
                        .action
                        .is_none_or(|action| filter.actions.iter().any(|value| value == action));
                    let scheme_matches = selection.scheme.is_none_or(|scheme| {
                        filter.schemes.iter().any(|value| equals_ignore_case(value, scheme))
                    });
                    let scheme_target_matches = selection.target != Target::Schemes || !filter.schemes.is_empty();
                    let query_matches = match selection.query {
                        None => true,
                        Some(query) => {
                            component_query_matches
                                || filter_query_values(filter).any(|value| contains_ignore_case(value, query))
                        }
                    };
                    action_matches && scheme_matches && scheme_target_matches && query_matches
                })
                .cloned()
                .collect();

            let has_filter_criteria =
                selection.action.is_some() || selection.scheme.is_some() || selection.target == Target::Schemes;
            let keep = if component_query_matches {
                !has_filter_criteria || !matching.is_empty()
            } else {
                !matching.is_empty()
            };
            if !keep {
                return None;
            }
            if has_filter_criteria || selection.query.is_some() {
                component.filters = matching;
            }
            Some(component)
        })
        .collect()
}

/// `ComponentInfo.queryValues`: the type, the name, and the permission.
fn component_query_values(component: &Component) -> impl Iterator<Item = &str> {
    [component.kind, component.name.as_str()]
        .into_iter()
        .chain(component.permission.as_deref())
}

/// `IntentFilterInfo.queryValues`: every list, in declaration order.
fn filter_query_values(filter: &Filter) -> impl Iterator<Item = &str> {
    [&filter.actions, &filter.categories, &filter.schemes, &filter.hosts, &filter.path_prefixes, &filter.mime_types]
        .into_iter()
        .flatten()
        .map(String::as_str)
}

fn chars_equal_ignore_case(a: char, b: char) -> bool {
    a == b || a.to_uppercase().eq(b.to_uppercase()) || a.to_lowercase().eq(b.to_lowercase())
}

/// `String.contains(query, ignoreCase = true)`.
fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let haystack: Vec<char> = haystack.chars().collect();
    let needle: Vec<char> = needle.chars().collect();
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.iter().zip(&needle).all(|(a, b)| chars_equal_ignore_case(*a, *b)))
}

/// `String.equals(other, ignoreCase = true)`.
fn equals_ignore_case(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    a.len() == b.len() && a.iter().zip(&b).all(|(a, b)| chars_equal_ignore_case(*a, *b))
}

/// `Result.toCompactString` for the non-XML targets.
fn compact_output(manifest: &Manifest, components: &[Component]) -> String {
    let mut out = format!(
        "package: {} (versionCode={}, versionName={}, minSdk={}, targetSdk={})",
        manifest.package_name,
        display_or_null(&manifest.version_code),
        display_or_null(&manifest.version_name),
        display_or_null(&manifest.min_sdk_version),
        display_or_null(&manifest.target_sdk_version),
    );
    for component in components {
        out.push('\n');
        out.push_str(component.kind);
        out.push(' ');
        out.push_str(&component.name);
        if let Some(target) = &component.target_activity {
            out.push_str(" -> ");
            out.push_str(target);
        }
        out.push_str(" (exported=");
        out.push_str(match component.exported {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        });
        if let Some(permission) = &component.permission {
            out.push_str(", permission=");
            out.push_str(permission);
        }
        out.push(')');

        for filter in &component.filters {
            out.push_str("\n  intent-filter [");
            let actions: Vec<&str> = filter
                .actions
                .iter()
                .map(|action| action.strip_prefix(ACTION_PREFIX).unwrap_or(action))
                .collect();
            out.push_str(&actions.join(", "));
            out.push(']');
            if !filter.categories.is_empty() {
                let categories: Vec<&str> = filter
                    .categories
                    .iter()
                    .map(|category| category.strip_prefix(CATEGORY_PREFIX).unwrap_or(category))
                    .collect();
                out.push_str(" categories=[");
                out.push_str(&categories.join(", "));
                out.push(']');
            }
            append_compact_list(&mut out, "schemes", &filter.schemes);
            append_compact_list(&mut out, "hosts", &filter.hosts);
            append_compact_list(&mut out, "paths", &filter.path_prefixes);
            append_compact_list(&mut out, "mimeTypes", &filter.mime_types);
        }
    }
    out
}

fn append_compact_list(out: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    out.push(' ');
    out.push_str(label);
    out.push_str("=[");
    out.push_str(&values.join(", "));
    out.push(']');
}

fn display_or_null<T: Display>(value: &Option<T>) -> String {
    value.as_ref().map_or_else(|| "null".to_string(), ToString::to_string)
}

/// `Result.toStructuredContent` for the non-XML targets.
fn structured_output(apk: &str, manifest: &Manifest, components: &[Component]) -> Value {
    json!({
        "apk": apk,
        "package_name": manifest.package_name,
        "version_code": manifest.version_code,
        "version_name": manifest.version_name,
        "min_sdk_version": manifest.min_sdk_version,
        "target_sdk_version": manifest.target_sdk_version,
        "components": components.iter().map(component_json).collect::<Vec<_>>(),
    })
}

fn component_json(component: &Component) -> Value {
    let mut value = json!({
        "type": component.kind,
        "name": component.name,
        "exported": component.exported,
        "permission": component.permission,
        "intent_filters": component.filters.iter().map(filter_json).collect::<Vec<_>>(),
    });
    if let (Some(target), Some(map)) = (&component.target_activity, value.as_object_mut()) {
        map.insert("target_activity".into(), json!(target));
    }
    value
}

fn filter_json(filter: &Filter) -> Value {
    json!({
        "actions": filter.actions,
        "categories": filter.categories,
        "schemes": filter.schemes,
        "hosts": filter.hosts,
        "path_prefixes": filter.path_prefixes,
        "mime_types": filter.mime_types,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualifies_only_dot_prefixed_class_names() {
        assert_eq!(full_class_name("com.example", ".Main"), "com.example.Main");
        assert_eq!(full_class_name("com.example", "com.other.Main"), "com.other.Main");
        assert_eq!(full_class_name("com.example", "Main"), "Main");
    }

    #[test]
    fn target_names_match_the_enum() {
        assert!(matches!(parse_target(Some("Activities")), Ok(Target::Activities)));
        assert!(matches!(parse_target(None), Ok(Target::All)));
        assert!(parse_target(Some("bogus")).is_err());
    }

    #[test]
    fn ignore_case_matching_is_substring_based() {
        assert!(contains_ignore_case("android.intent.action.VIEW", "view"));
        assert!(!contains_ignore_case("https", "http "));
        assert!(equals_ignore_case("HTTPS", "https"));
        assert!(!equals_ignore_case("http", "https"));
    }
}
