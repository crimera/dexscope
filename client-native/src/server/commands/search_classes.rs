//! Native `search_classes`, ported from `SearchClasses.kt` and the
//! `fromLoadedClasses` path of `ClassIndex.kt`.
//!
//! The search reads class headers only. Descriptors drive ordering and
//! matching; the header, interface list, and member counts are read for the
//! classes that reach the requested page.

use crate::server::Ctx;
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, compact_no_matches, safe_message};
use regex::Regex;
use serde_json::json;

const DEFAULT_LIMIT: i32 = 25;
const MAX_LIMIT: i32 = 100;
const ACC_INTERFACE: u32 = 0x0200;

/// The class-applicable flags of dexlib2's `AccessFlags.formatAccessFlagsForClass`,
/// in declaration order.
const CLASS_FLAG_NAMES: [(u32, &str); 10] = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    Contains,
    Prefix,
    Exact,
    Regex,
}

/// One class of the namespace, sorted by descriptor.
struct ClassEntry {
    descriptor: String,
    class: ClassRef,
    /// Index into `LoadedApk::entries` of the first DEX entry that defines `descriptor`.
    dex_entry: usize,
}

/// A `SearchClasses.ClassFilter`: a normalized class name or descriptor.
struct ClassFilter {
    descriptor: String,
    simple_name: Option<String>,
}

/// The query forms that the name matchers compare against.
struct Forms {
    raw: String,
    internal: String,
    slash: String,
    dotted: String,
}

impl Forms {
    fn new(query: &str) -> Self {
        let internal = strip_descriptor(query);
        Self {
            raw: query.to_string(),
            internal: internal.to_string(),
            slash: internal.replace('.', "/"),
            dotted: internal.replace('/', "."),
        }
    }
}

/// The descriptor matchers from `SearchClasses.buildDescriptorMatcher`.
enum Matcher {
    Contains(Forms),
    Prefix(Forms),
    Exact(Forms),
    Regex(Regex),
}

impl Matcher {
    fn matches(&self, descriptor: &str) -> bool {
        let (forms, compare): (&Forms, fn(&str, &str) -> bool) = match self {
            Matcher::Regex(regex) => return regex.is_match(descriptor),
            Matcher::Contains(forms) => (forms, |a, b| a.contains(b)),
            Matcher::Prefix(forms) => (forms, |a, b| a.starts_with(b)),
            Matcher::Exact(forms) => (forms, |a, b| a == b),
        };
        let name = strip_descriptor(descriptor);
        compare(descriptor, &forms.raw)
            || compare(name, &forms.internal)
            || compare(&name.replace('.', "/"), &forms.slash)
            || compare(&name.replace('/', "."), &forms.dotted)
    }
}

/// The validated, normalized request handed to the scan.
struct Criteria<'a> {
    query: Option<&'a str>,
    mode: MatchMode,
    matcher: Option<Matcher>,
    package: Option<String>,
    superclass: Option<ClassFilter>,
    interface: Option<ClassFilter>,
    include_inner_classes: bool,
    offset: usize,
    limit: usize,
}

/// The scan result: the formatted page and the number of matches before paging.
struct Page {
    classes: Vec<String>,
    total: usize,
}

pub fn search_classes(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let query = args.optional_string(&["query"])?;
    let match_mode = parse_match_mode(args.optional_string(&["match_mode"])?.as_deref())?;
    let package_filter = args.optional_string(&["package_filter"])?;
    let superclass = args.optional_string(&["superclass"])?;
    let implements_interface = args.optional_string(&["implements_interface"])?;
    let include_inner_classes = args.boolean("include_inner_classes", true)?;
    let offset = args.int("offset", 0)?;
    let limit = args.int("limit", DEFAULT_LIMIT)?;

    // Same checks, in the same order, as `SearchClasses.validateRequest`.
    let has_filter = [&query, &package_filter, &superclass, &implements_interface]
        .iter()
        .any(|value| value.as_deref().is_some_and(|text| !text.trim().is_empty()));
    if !has_filter {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "At least one of query, package_filter, superclass, or implements_interface is required.",
            "Provide at least one non-empty class search criterion.",
        ));
    }
    let superclass_filter =
        superclass.as_deref().map(|value| normalize_class_filter(value, "superclass")).transpose()?;
    let interface_filter = implements_interface
        .as_deref()
        .map(|value| normalize_class_filter(value, "implements_interface"))
        .transpose()?;
    if offset < 0 {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "offset must be non-negative.",
            "Use a 0-based offset greater than or equal to zero.",
        ));
    }
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("limit must be between 1 and {MAX_LIMIT}."),
            format!("Use a limit in the documented range 1..{MAX_LIMIT}."),
        ));
    }

    let matcher = descriptor_matcher(query.as_deref(), match_mode)?;
    let package = package_filter.as_deref().map(normalize_package).transpose()?;
    let criteria = Criteria {
        query: query.as_deref(),
        mode: match_mode,
        matcher,
        package,
        superclass: superclass_filter,
        interface: interface_filter,
        include_inner_classes,
        offset: offset as usize,
        limit: limit as usize,
    };

    let loaded = ctx.repo.load(&apk)?;
    let classes = namespace_index(&loaded);
    let page = scan(&loaded, &classes, &criteria)?;

    let total = page.total;
    let page_start = criteria.offset.min(total);
    let page_end = total.min(page_start + page.classes.len());
    let has_more = page_end < total;
    let next_offset = has_more.then_some(page_end);
    let structured = json!({
        "format": "compact",
        "classes": page.classes,
        "pagination": {
            "total_matches": total,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "next_offset": next_offset,
        },
    });
    let table = args.boolean("table", false)?;
    let compact = compact_no_matches(page.classes.join("\n"), table);
    Ok(DispatchResult::new(structured, compact))
}

fn parse_match_mode(value: Option<&str>) -> Result<MatchMode, Failure> {
    let Some(value) = value else {
        return Ok(MatchMode::Contains);
    };
    let normalized = value.to_lowercase().replace('-', "_");
    match normalized.as_str() {
        "contains" => Ok(MatchMode::Contains),
        "prefix" => Ok(MatchMode::Prefix),
        "exact" => Ok(MatchMode::Exact),
        "regex" => Ok(MatchMode::Regex),
        _ => Err(Failure::new(
            "INVALID_ARGUMENT",
            format!("Invalid MatchMode value '{value}'."),
            "Use one of: contains, prefix, exact, regex.",
        )),
    }
}

/// The `SearchClasses` package check: trims `/`, turns dots into slashes, and rejects an empty prefix.
fn normalize_package(value: &str) -> Result<String, Failure> {
    let normalized = value.trim_matches('/').replace('.', "/");
    if normalized.is_empty() {
        return Err(Failure::new(
            "INVALID_ARGUMENT",
            "package_filter must contain a non-empty package prefix.",
            "Provide an internal package prefix such as com/example or omit package_filter.",
        ));
    }
    Ok(normalized)
}

/// `SearchClasses.normalizeClassFilter`: accepts a Java name, a descriptor, or a simple name.
fn normalize_class_filter(value: &str, name: &str) -> Result<ClassFilter, Failure> {
    let mut body = value.trim();
    if body.starts_with('L') && (body.ends_with(';') || body.contains('/') || body.contains('.')) {
        body = &body[1..];
    }
    body = body.strip_suffix(';').unwrap_or(body);
    let body = body.replace('.', "/");

    let is_valid = !body.is_empty()
        && !body.starts_with('/')
        && !body.ends_with('/')
        && !body.contains("//")
        && body
            .split('/')
            .all(|segment| !segment.is_empty() && segment.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$'));
    if !is_valid {
        return Err(Failure::new(
            "INVALID_DESCRIPTOR",
            format!(
                "{name} must be a class name or descriptor such as android.app.Activity or Landroid/app/Activity;."
            ),
            "Provide a Java name, a smali descriptor, or a simple class name.",
        ));
    }

    let simple_name = (!body.contains('/')).then(|| body.clone());
    Ok(ClassFilter { descriptor: format!("L{body};"), simple_name })
}

/// `SearchClasses.matchesClassFilter` with the candidate already known to be present.
fn matches_class_filter(candidate: &str, filter: &ClassFilter) -> bool {
    let mut body = candidate.trim();
    if body.starts_with('L') && (body.ends_with(';') || body.contains('/') || body.contains('.')) {
        body = &body[1..];
    }
    let body = body.strip_suffix(';').unwrap_or(body).replace('.', "/");
    match &filter.simple_name {
        Some(simple) => body == *simple || body.strip_suffix(simple.as_str()).is_some_and(|rest| rest.ends_with('/')),
        None => filter.descriptor.strip_prefix('L').and_then(|rest| rest.strip_suffix(';')) == Some(body.as_str()),
    }
}

/// `SearchClasses.buildDescriptorMatcher`. Returns `None` when there is no query.
fn descriptor_matcher(query: Option<&str>, mode: MatchMode) -> Result<Option<Matcher>, Failure> {
    let Some(query) = query else {
        return Ok(None);
    };
    let matcher = match mode {
        MatchMode::Contains => Matcher::Contains(Forms::new(query)),
        MatchMode::Prefix => Matcher::Prefix(Forms::new(query)),
        MatchMode::Exact => Matcher::Exact(Forms::new(query)),
        // Java and Rust regex syntax differ, so the JVM daemon answers requests the
        // Rust engine cannot compile. It gives the canonical INVALID_REGEX message.
        MatchMode::Regex => Matcher::Regex(Regex::new(query).map_err(|_| Failure::forward_to_jvm())?),
    };
    Ok(Some(matcher))
}

/// The namespace sorted by descriptor, as `ClassIndex.fromLoadedClasses` builds it.
fn namespace_index(apk: &LoadedApk) -> Vec<ClassEntry> {
    let mut classes: Vec<ClassEntry> = apk
        .classes()
        .map(|class| ClassEntry { descriptor: apk.descriptor(class), class, dex_entry: class.entry })
        .collect();
    // Stable, so duplicate descriptors keep namespace order.
    classes.sort_by(|a, b| a.descriptor.cmp(&b.descriptor));
    // The first definition in namespace order names the DEX entry of each descriptor.
    let mut owner = 0;
    for index in 0..classes.len() {
        if index == 0 || classes[index - 1].descriptor != classes[index].descriptor {
            owner = classes[index].class.entry;
        }
        classes[index].dex_entry = owner;
    }
    classes
}

/// `ClassIndex.selectCandidates`: narrows the scan with a binary search where the Kotlin does.
fn select_candidates<'a>(
    classes: &'a [ClassEntry],
    query: Option<&str>,
    mode: MatchMode,
    package: Option<&str>,
) -> &'a [ClassEntry] {
    if let (MatchMode::Exact, Some(query)) = (mode, query) {
        // Only the last definition of a descriptor is reachable here, as in `associateBy`.
        let internal = strip_descriptor(query).replace('.', "/");
        let exact = find_last(classes, query)
            .or_else(|| find_last(classes, &format!("L{internal};")))
            .or_else(|| find_last(classes, &format!("L{};", internal.replace('/', "."))));
        return match exact {
            Some(index) => &classes[index..=index],
            None => &[],
        };
    }
    if let (MatchMode::Prefix, Some(query)) = (mode, query)
        && query.starts_with('L')
        && let Some(range) = prefix_range(classes, query)
    {
        return range;
    }
    if let (None, Some(package)) = (query, package)
        && let Some(range) = prefix_range(classes, &format!("L{package}"))
    {
        return range;
    }
    classes
}

/// The index of the last entry whose descriptor equals `descriptor`.
fn find_last(classes: &[ClassEntry], descriptor: &str) -> Option<usize> {
    let end = classes.partition_point(|entry| entry.descriptor.as_str() <= descriptor);
    (end > 0 && classes[end - 1].descriptor == descriptor).then(|| end - 1)
}

/// The entries whose descriptors start with `prefix`, or `None` when there are none.
fn prefix_range<'a>(classes: &'a [ClassEntry], prefix: &str) -> Option<&'a [ClassEntry]> {
    let start = classes.partition_point(|entry| entry.descriptor.as_str() < prefix);
    let end = match next_prefix(prefix) {
        Some(next) => classes.partition_point(|entry| entry.descriptor.as_str() < next.as_str()),
        None => classes.len(),
    };
    if start < end { Some(&classes[start..end]) } else { None }
}

/// The smallest string greater than every string that starts with `prefix`.
fn next_prefix(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();
    while bytes.last() == Some(&0xff) {
        bytes.pop();
    }
    let last = bytes.last_mut()?;
    *last += 1;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// `ClassIndex.search`: filters the candidates, counts every match, and formats the requested page.
fn scan(apk: &LoadedApk, classes: &[ClassEntry], criteria: &Criteria) -> Result<Page, Failure> {
    let candidates = select_candidates(classes, criteria.query, criteria.mode, criteria.package.as_deref());
    let mut total = 0;
    let mut page = Vec::with_capacity(criteria.limit.min(100));
    for entry in candidates {
        if !criteria.include_inner_classes && entry.descriptor.contains('$') {
            continue;
        }
        if let Some(package) = &criteria.package
            && !strip_descriptor(&entry.descriptor).starts_with(package.as_str())
        {
            continue;
        }
        let dex = apk.dex(entry.class);
        let index = entry.class.index;
        if let Some(filter) = &criteria.superclass {
            let superclass = dex.classes().header(index).superclass;
            if !superclass.is_some_and(|t| matches_class_filter(&dex.type_descriptor(t), filter)) {
                continue;
            }
        }
        if let Some(filter) = &criteria.interface
            && !dex.classes().interfaces(index).iter().any(|t| matches_class_filter(&dex.type_descriptor(*t), filter))
        {
            continue;
        }
        if let Some(matcher) = &criteria.matcher
            && !matcher.matches(&entry.descriptor)
        {
            continue;
        }

        let result_index = total;
        total += 1;
        if result_index >= criteria.offset && page.len() < criteria.limit {
            page.push(format_class(apk, entry)?);
        }
    }
    Ok(Page { classes: page, total })
}

/// `ClassIndex.formatClass`: one compact class summary line.
fn format_class(apk: &LoadedApk, entry: &ClassEntry) -> Result<String, Failure> {
    let dex = apk.dex(entry.class);
    let index = entry.class.index;
    let header = dex.classes().header(index);
    let flags = header.access_flags.bits();
    let is_interface = flags & ACC_INTERFACE != 0;

    let descriptor = dex.type_descriptor(header.class_type);
    let mut words: Vec<&str> =
        CLASS_FLAG_NAMES.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| *name).collect();
    if !is_interface {
        words.push("class");
    }
    words.push(&descriptor);
    let mut line = words.join(" ");

    if !is_interface && let Some(superclass) = header.superclass {
        line.push_str(" extends ");
        line.push_str(&dex.type_descriptor(superclass));
    }
    let mut interfaces: Vec<String> =
        dex.classes().interfaces(index).iter().map(|t| dex.type_descriptor(*t).into_owned()).collect();
    interfaces.sort();
    if !interfaces.is_empty() {
        line.push_str(" implements ");
        line.push_str(&interfaces.join(", "));
    }

    let counts = dex.class_member_counts(index).map_err(|error| {
        Failure::new(
            "DEX_PARSE_FAILED",
            format!("Could not search class declarations in APK '{}': {}", apk.apk, safe_message(&error.to_string())),
            "Replace or re-obtain the APK, then retry the class search.",
        )
    })?;
    let (fields, methods) =
        counts.map_or((0, 0), |c| (c.static_fields + c.instance_fields, c.direct_methods + c.virtual_methods));
    let dex_entry = &apk.entries[entry.dex_entry].name;
    line.push_str(&format!(" [dex: {dex_entry}, fields: {fields}, methods: {methods}]"));
    Ok(line)
}

/// `strip_descriptor`: Kotlin's `removePrefix("L").removeSuffix(";")`.
fn strip_descriptor(value: &str) -> &str {
    let value = value.strip_prefix('L').unwrap_or(value);
    value.strip_suffix(';').unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_java_names_descriptors_and_simple_names() {
        let java = normalize_class_filter(" android.app.Activity ", "superclass").unwrap();
        assert_eq!(java.descriptor, "Landroid/app/Activity;");
        assert_eq!(java.simple_name, None);

        let descriptor = normalize_class_filter("Landroid/app/Activity;", "superclass").unwrap();
        assert_eq!(descriptor.descriptor, "Landroid/app/Activity;");
        assert_eq!(descriptor.simple_name, None);

        let simple = normalize_class_filter("Activity", "superclass").unwrap();
        assert_eq!(simple.descriptor, "LActivity;");
        assert_eq!(simple.simple_name.as_deref(), Some("Activity"));

        let dollar = normalize_class_filter("Landroid/a/B$C1;", "implements_interface").unwrap();
        assert_eq!(dollar.descriptor, "Landroid/a/B$C1;");

        let starts_with_l = normalize_class_filter("Lfoo", "superclass").unwrap();
        assert_eq!(starts_with_l.descriptor, "LLfoo;");
        assert_eq!(starts_with_l.simple_name.as_deref(), Some("Lfoo"));
    }

    #[test]
    fn rejects_malformed_class_filters() {
        for value in ["", "/a", "a/", "a//b", "a b", "a-b", "L;", "android..app", "android app Activity"] {
            let error = normalize_class_filter(value, "superclass").err();
            assert_eq!(error.map(|f| f.code).as_deref(), Some("INVALID_DESCRIPTOR"), "value {value:?}");
        }
    }

    #[test]
    fn contains_matches_descriptor_and_name_forms() {
        let matcher = descriptor_matcher(Some("MainActivity"), MatchMode::Contains).unwrap().unwrap();
        assert!(matcher.matches("Lcom/example/app/MainActivity;"));
        assert!(matcher.matches("Lcom/example/app/MainActivityTwo;"));
        assert!(!matcher.matches("Lcom/example/app/Other;"));

        // A dotted query matches the slash form of the descriptor, and a slash query matches the dotted form.
        let dotted = descriptor_matcher(Some("example.app.Main"), MatchMode::Contains).unwrap().unwrap();
        assert!(dotted.matches("Lcom/example/app/MainActivity;"));
        let slashed = descriptor_matcher(Some("com/example"), MatchMode::Contains).unwrap().unwrap();
        assert!(slashed.matches("Lcom/example/app/MainActivity;"));

        // An `L...;` query is compared with its descriptor wrapper removed, as well as whole.
        let descriptor_query =
            descriptor_matcher(Some("Lcom/example/app/Main;"), MatchMode::Contains).unwrap().unwrap();
        assert!(descriptor_query.matches("Lcom/example/app/MainActivity;"));
        assert!(!descriptor_query.matches("Lcom/example/other/MainActivity;"));
    }

    #[test]
    fn regex_that_rust_cannot_compile_forwards_to_jvm() {
        let error = descriptor_matcher(Some("([unclosed"), MatchMode::Regex).err();
        assert!(error.is_some_and(|f| f.is_forward()));
    }

    #[test]
    fn next_prefix_bumps_the_last_byte() {
        assert_eq!(next_prefix("Lcom/").as_deref(), Some("Lcom0"));
        assert_eq!(next_prefix("").as_deref(), None);
    }
}
