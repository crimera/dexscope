//! A read-only model of `resources.arsc` that answers the questions `ResolveResource.kt` asks
//! ARSCLib: which resources exist, their names and types, their entries per configuration, how
//! a configuration is labelled, how a value is shown, and how a style string reads.
//!
//! The table itself is parsed lazily by reseam-apk (`ResourceTable`); this layer adds ARSCLib's
//! conventions on top. Anything ARSCLib handles in a way this port does not reproduce (several
//! packages, split-type offsets, multi-span styled strings, malformed entries) is answered by
//! reported as `RESOURCE_PARSE_FAILED`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use reseam_apk::resources::{EntryValue, ResEntry, ResPackage, ResType};
use reseam_apk::{ResValue, ResourceTable};

use super::smali::javafmt;
use crate::server::Ctx;
use crate::server::apk::{self, LoadedApk};
use crate::server::wire::{Failure, safe_message};

pub type R<T> = Result<T, Failure>;

/// A table this port cannot model (several packages, malformed chunks): ARSCLib's decode error.
pub fn malformed(detail: &str) -> Failure {
    Failure::new(
        "RESOURCE_PARSE_FAILED",
        format!("Could not decode resources.arsc: {detail}"),
        "Replace or re-obtain the APK, then retry the resource lookup.",
    )
}

fn parse_error<E: std::fmt::Display>(error: E) -> Failure {
    malformed(&error.to_string())
}

pub const RESOURCES_ENTRY: &str = "resources.arsc";

// ---------------------------------------------------------------------------------------------
// Value types.
// ---------------------------------------------------------------------------------------------

/// ARSCLib's `ValueType`, for the kinds it knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Null,
    Reference,
    Attribute,
    Float,
    Dimension,
    Fraction,
    Dec,
    Hex,
    Boolean,
    ColorArgb8,
    ColorRgb8,
    ColorArgb4,
    ColorRgb4,
    String,
    DynamicReference,
    DynamicAttribute,
}

impl Kind {
    pub fn of(value: ResValue) -> Option<Self> {
        Some(match value.kind {
            0 => Self::Null,
            1 => Self::Reference,
            2 => Self::Attribute,
            3 => Self::String,
            4 => Self::Float,
            5 => Self::Dimension,
            6 => Self::Fraction,
            7 => Self::DynamicReference,
            8 => Self::DynamicAttribute,
            0x10 => Self::Dec,
            0x11 => Self::Hex,
            0x12 => Self::Boolean,
            0x1c => Self::ColorArgb8,
            0x1d => Self::ColorRgb8,
            0x1e => Self::ColorArgb4,
            0x1f => Self::ColorRgb4,
            _ => return None,
        })
    }

    pub fn is_color(self) -> bool {
        matches!(self, Self::ColorArgb8 | Self::ColorRgb8 | Self::ColorArgb4 | Self::ColorRgb4)
    }

    /// `ValueType.isReference`: reference or attribute, plain or dynamic.
    pub fn is_reference(self) -> bool {
        matches!(self, Self::Reference | Self::Attribute | Self::DynamicReference | Self::DynamicAttribute)
    }
}

pub fn hex_id(id: u32) -> String {
    format!("0x{id:08x}")
}

// ---------------------------------------------------------------------------------------------
// Loading.
// ---------------------------------------------------------------------------------------------

pub struct Arsc {
    table: Arc<ResourceTable>,
    package: usize,
    /// The package's type id offset: a type chunk's id plus this is the type id in a resource id.
    type_offset: u32,
    /// Configuration chunks of each effective type id, in file order.
    types: BTreeMap<u8, Vec<usize>>,
    /// The raw table, for the style section the table model does not expose.
    raw: reseam_apk::Bytes,
    /// The packages of the bundled Android framework table ARSCLib adds to a loaded APK.
    framework: Vec<Arc<Arsc>>,
}

/// The framework tables ARSCLib bundles (`frameworks/android/android-NN.apk`).
const FRAMEWORKS: [(i32, &[u8]); 14] = [
    (23, include_bytes!("../../../assets/frameworks/android-23.apk")),
    (24, include_bytes!("../../../assets/frameworks/android-24.apk")),
    (25, include_bytes!("../../../assets/frameworks/android-25.apk")),
    (26, include_bytes!("../../../assets/frameworks/android-26.apk")),
    (27, include_bytes!("../../../assets/frameworks/android-27.apk")),
    (28, include_bytes!("../../../assets/frameworks/android-28.apk")),
    (29, include_bytes!("../../../assets/frameworks/android-29.apk")),
    (30, include_bytes!("../../../assets/frameworks/android-30.apk")),
    (31, include_bytes!("../../../assets/frameworks/android-31.apk")),
    (32, include_bytes!("../../../assets/frameworks/android-32.apk")),
    (33, include_bytes!("../../../assets/frameworks/android-33.apk")),
    (34, include_bytes!("../../../assets/frameworks/android-34.apk")),
    (35, include_bytes!("../../../assets/frameworks/android-35.apk")),
    (36, include_bytes!("../../../assets/frameworks/android-36.apk")),
];

const ATTR_COMPILE_SDK_VERSION: u32 = 0x0101_0572;
const ATTR_TARGET_SDK_VERSION: u32 = 0x0101_0270;

/// `InternalFrameworks.getBestMatch`: the bundled version nearest `version`, or the latest. One
/// `Arsc` per package of the framework table.
fn framework_for(version: Option<i32>) -> R<Vec<Arc<Arsc>>> {
    let wanted = version.map_or(36, |version| version.clamp(23, 36));
    type Parsed = std::collections::HashMap<i32, Vec<Arc<Arsc>>>;
    static PARSED: OnceLock<Mutex<Parsed>> = OnceLock::new();
    let mut parsed = PARSED.get_or_init(Default::default).lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(packages) = parsed.get(&wanted) {
        return Ok(packages.clone());
    }
    let (_, apk) = FRAMEWORKS.iter().find(|(version, _)| *version == wanted).ok_or_else(|| malformed("unexpected table layout"))?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(*apk)).map_err(parse_error)?;
    let mut bytes = Vec::new();
    archive.by_name(RESOURCES_ENTRY).map_err(parse_error)?.read_to_end(&mut bytes).map_err(parse_error)?;
    sort_sparse_indexes(&mut bytes);
    let raw = reseam_apk::Bytes::from_vec(bytes);
    let table = Arc::new(ResourceTable::parse(raw.clone()).map_err(parse_error)?);
    let packages: Vec<Arc<Arsc>> = (0..table.packages().len())
        .map(|index| Arsc::new(Arc::clone(&table), index, raw.clone(), Vec::new()).map(Arc::new))
        .collect::<R<_>>()?;
    parsed.insert(wanted, packages.clone());
    Ok(packages)
}

/// The bundled tables store sparse type indexes in descending order, which ARSCLib reads by scanning
/// but reseam binary-searches. Each record carries its own offset, so ordering them ascending leaves
/// the entries as they were.
fn sort_sparse_indexes(table: &mut [u8]) {
    let (Some(mut at), true) = (u16_at(table, 2).map(usize::from), table.len() >= 8) else { return };
    while at + 8 <= table.len() {
        let (Some(kind), Some(size)) = (u16_at(table, at), u32_at(table, at + 4).map(|size| size as usize)) else { return };
        if size == 0 {
            return;
        }
        if kind == 0x0200 {
            let Some(header) = u16_at(table, at + 2).map(usize::from) else { return };
            let end = (at + size).min(table.len());
            let mut child = at + header;
            while child + 20 <= end {
                let (Some(child_kind), Some(child_header), Some(child_size)) =
                    (u16_at(table, child), u16_at(table, child + 2), u32_at(table, child + 4))
                else {
                    return;
                };
                let (child_header, child_size) = (usize::from(child_header), child_size as usize);
                if child_size == 0 {
                    return;
                }
                if child_kind == 0x0201 && table[child + 9] & 1 != 0 {
                    let count = u32_at(table, child + 12).unwrap_or(0) as usize;
                    let start = child + child_header;
                    if let Some(records) = table.get_mut(start..start + count * 4) {
                        let mut sorted: Vec<[u8; 4]> = records.chunks_exact(4).map(|r| [r[0], r[1], r[2], r[3]]).collect();
                        sorted.sort_by_key(|record| u16::from_le_bytes([record[0], record[1]]));
                        for (slot, record) in records.chunks_exact_mut(4).zip(sorted) {
                            slot.copy_from_slice(&record);
                        }
                    }
                }
                child += child_size;
            }
        }
        at += size;
    }
}

/// `ApkModule.getAndroidFrameworkVersion`: the larger of the compile and target SDK versions.
fn framework_version(manifest: &[u8]) -> R<Option<i32>> {
    use reseam_apk::axml::{AxmlDocument, AxmlEvent};
    let document = AxmlDocument::parse(manifest).map_err(parse_error)?;
    let text = |index: u32| document.string(index).map(std::borrow::Cow::into_owned).unwrap_or_default();
    let mut depth = 0usize;
    let mut root_seen = false;
    let (mut compile, mut platform, mut target) = (None, None, None);
    let mut uses_sdk_seen = false;
    for event in document.events() {
        match event {
            AxmlEvent::StartElement { name, attributes, .. } => {
                depth += 1;
                if depth == 1 && !root_seen && text(*name) == "manifest" {
                    root_seen = true;
                    for attribute in attributes {
                        let value = attribute.value();
                        if value.kind != ResValue::INT_DEC {
                            continue;
                        }
                        let id = document.resource_id_for(attribute.name()).unwrap_or(0);
                        if id == ATTR_COMPILE_SDK_VERSION && compile.is_none() {
                            compile = Some(value.data as i32);
                        }
                        if text(attribute.name()) == "platformBuildVersionCode" && platform.is_none() {
                            platform = Some(value.data as i32);
                        }
                    }
                } else if depth == 2 && root_seen && !uses_sdk_seen && text(*name) == "uses-sdk" {
                    uses_sdk_seen = true;
                    for attribute in attributes {
                        let value = attribute.value();
                        let id = document.resource_id_for(attribute.name()).unwrap_or(0);
                        if id == ATTR_TARGET_SDK_VERSION && value.kind == ResValue::INT_DEC && target.is_none() {
                            target = Some(value.data as i32);
                        }
                    }
                }
            }
            AxmlEvent::EndElement { .. } => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let mut version = compile.or(platform);
    match (version, target) {
        (None, target) => version = target,
        (Some(current), Some(target)) if target > current => version = Some(target),
        _ => {}
    }
    Ok(version)
}

/// One parse of an APK's `resources.arsc`, shared by `find`, `res` and `color`: the table, the
/// string-entry index `find` reads, and the ARSCLib-style model `res` and `color` read, each built
/// on first use.
pub struct ResTable {
    pub table: Arc<ResourceTable>,
    raw: reseam_apk::Bytes,
    manifest: Option<Vec<u8>>,
    entries: OnceLock<Result<reseam_apk::resources::StringEntries, String>>,
    model: OnceLock<R<Arc<Arsc>>>,
}

impl ResTable {
    /// Parses `resources.arsc`; `manifest` is the binary `AndroidManifest.xml`, which picks the
    /// framework table.
    pub fn parse(arsc: Vec<u8>, manifest: Option<Vec<u8>>) -> Result<Self, String> {
        let raw = reseam_apk::Bytes::from_vec(arsc);
        let table = Arc::new(ResourceTable::parse(raw.clone()).map_err(|error| error.to_string())?);
        Ok(Self { table, raw, manifest, entries: OnceLock::new(), model: OnceLock::new() })
    }

    pub fn string_entries(&self) -> Result<&reseam_apk::resources::StringEntries, &str> {
        self.entries.get_or_init(|| self.table.string_entries().map_err(|error| error.to_string())).as_ref().map_err(String::as_str)
    }

    /// The ARSCLib-style model, with the framework tables the manifest's SDK versions select.
    pub fn model(&self) -> R<Arc<Arsc>> {
        self.model.get_or_init(|| self.build_model()).clone()
    }

    fn build_model(&self) -> R<Arc<Arsc>> {
        // ARSCLib searches every package in turn; one package is the case this port reproduces.
        if self.table.packages().len() != 1 {
            return Err(malformed("the table has several packages"));
        }
        let version = match &self.manifest {
            Some(manifest) => framework_version(manifest)?,
            None => None,
        };
        // An APK that is itself the Android framework gets none.
        let own_package = self.table.packages().first().map(ResPackage::id);
        let framework = if own_package == Some(1) { Vec::new() } else { framework_for(version)? };
        Ok(Arc::new(Arsc::new(Arc::clone(&self.table), 0, self.raw.clone(), framework)?))
    }
}

/// `resources.arsc` and `AndroidManifest.xml` of the archive at `path`; `None` without the table.
fn read_parts(path: &Path) -> R<Option<(Vec<u8>, Option<Vec<u8>>)>> {
    let mut archive = zip::ZipArchive::new(File::open(path).map_err(parse_error)?).map_err(parse_error)?;
    let arsc = {
        let mut entry = match archive.by_name(RESOURCES_ENTRY) {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(error) => return Err(parse_error(error)),
        };
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut bytes).map_err(parse_error)?;
        bytes
    };
    let manifest = match archive.by_name("AndroidManifest.xml") {
        Ok(mut entry) => {
            let mut manifest = Vec::new();
            entry.read_to_end(&mut manifest).map_err(parse_error)?;
            Some(manifest)
        }
        Err(zip::result::ZipError::FileNotFound) => None,
        Err(error) => return Err(parse_error(error)),
    };
    Ok(Some((arsc, manifest)))
}

/// The single per-APK resource table: `resources.arsc` is parsed once for as long as the APK
/// stays loaded. `Ok(None)` when the archive has no `resources.arsc`.
pub fn res_table(loaded: &LoadedApk) -> Arc<Result<Option<ResTable>, String>> {
    loaded.cached(|loaded| {
        let path = apk::resolve(&loaded.apk).map_err(|failure| failure.message)?;
        match read_parts(&path) {
            Ok(Some((arsc, manifest))) => ResTable::parse(arsc, manifest).map(Some),
            Ok(None) => Ok(None),
            Err(failure) => Err(failure.message),
        }
    })
}

/// The model of `apk`'s table, or `None` without `resources.arsc`. An APK the repository loads
/// shares the cached parse; any other archive (no DEX, a split bundle) is parsed for this request.
pub fn load(ctx: &Ctx, apk: &str) -> R<Option<Arc<Arsc>>> {
    let parse_failed = |detail: &str| {
        Failure::new(
            "RESOURCE_PARSE_FAILED",
            format!("Could not load resources.arsc from APK '{apk}': {}", safe_message(detail)),
            "Replace or re-obtain the APK, then retry the resource lookup.",
        )
    };
    if let Ok(loaded) = ctx.repo.load(apk) {
        return match &*res_table(&loaded) {
            Ok(Some(table)) => table.model().map(Some),
            Ok(None) => Ok(None),
            Err(detail) => Err(parse_failed(detail)),
        };
    }
    let path = apk::resolve(apk)?;
    let Some((arsc, manifest)) = read_parts(&path).map_err(|failure| parse_failed(&failure.message))? else {
        return Ok(None);
    };
    ResTable::parse(arsc, manifest).map_err(|detail| parse_failed(&detail))?.model().map(Some)
}

/// One entry of a resource in one configuration.
pub struct Entry<'a> {
    pub resource_id: u32,
    /// The configuration as stored, size field included.
    pub config: &'a [u8],
    pub value: EntryKind,
    /// The table the entry belongs to: its string pool decodes string values.
    pub owner: &'a Arsc,
}

pub enum EntryKind {
    Scalar(ResValue),
    Complex { parent: u32, items: Vec<MapItem> },
}

#[derive(Clone, Copy)]
pub struct MapItem {
    pub name_id: u32,
    pub value: ResValue,
}

impl Entry<'_> {
    pub fn is_complex(&self) -> bool {
        matches!(self.value, EntryKind::Complex { .. })
    }

    /// `Entry.resValue`: the value of a scalar entry.
    pub fn scalar(&self) -> Option<ResValue> {
        match self.value {
            EntryKind::Scalar(value) => Some(value),
            EntryKind::Complex { .. } => None,
        }
    }
}

impl Arsc {
    fn new(table: Arc<ResourceTable>, package: usize, raw: reseam_apk::Bytes, framework: Vec<Arc<Arsc>>) -> R<Self> {
        let package_ref = table.packages().get(package).ok_or_else(|| malformed("unexpected table layout"))?;
        let type_offset = package_type_offset(raw.as_bytes(), package).ok_or_else(|| malformed("unexpected table layout"))?;
        let mut types: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
        for (index, res_type) in package_ref.types().iter().enumerate() {
            let effective = u8::try_from(u32::from(res_type.id()) + type_offset).map_err(|_| malformed("unexpected table layout"))?;
            types.entry(effective).or_default().push(index);
        }
        Ok(Self { table, package, type_offset, types, raw, framework })
    }

    fn package(&self) -> &ResPackage {
        &self.table.packages()[self.package]
    }

    pub fn package_id(&self) -> u32 {
        self.package().id()
    }

    pub fn package_name(&self) -> String {
        self.package().name()
    }

    /// `ResourceEntry.getPackageName`: the package that owns `id`, which is a framework package
    /// for an `android` resource.
    pub fn package_name_of(&self, id: u32) -> String {
        self.owner(id).map_or_else(|| self.package_name(), Arsc::package_name)
    }

    fn configs(&self, type_id: u8) -> impl Iterator<Item = &ResType> {
        self.types.get(&type_id).into_iter().flatten().map(|&index| &self.package().types()[index])
    }

    fn entry_count(&self, type_id: u8) -> usize {
        self.configs(type_id).map(ResType::len).max().unwrap_or(0)
    }

    /// `TableBlock.getResources()`: every index of every type, in id order, defined or not.
    pub fn all_resource_ids(&self) -> impl Iterator<Item = u32> + '_ {
        let package = self.package_id() << 24;
        self.types.keys().flat_map(move |&type_id| {
            (0..self.entry_count(type_id)).map(move |index| package | (u32::from(type_id) << 16) | index as u32)
        })
    }

    /// The table whose package owns `id`: this one, or the bundled framework for its package.
    fn owner(&self, id: u32) -> Option<&Arsc> {
        if id == 0 || id >> 24 == 0 {
            return None;
        }
        if id >> 24 == self.package_id() {
            return Some(self);
        }
        // `getAllPackages` offers each framework package in turn; the first that holds the entry wins.
        let (type_id, index) = ((id >> 16) as u8, (id & 0xffff) as usize);
        let candidates = || self.framework.iter().map(Arc::as_ref).filter(|framework| framework.package_id() == id >> 24);
        candidates()
            .find(|framework| framework.defines(type_id, index))
            .or_else(|| candidates().find(|framework| index < framework.entry_count(type_id)))
    }

    /// True when some configuration of the type holds a non-null entry at `index`.
    fn defines(&self, type_id: u8, index: usize) -> bool {
        self.configs(type_id).any(|res_type| res_type.entry(index).is_ok_and(|entry| entry.is_some()))
    }

    /// `TableBlock.getResource(id) != null`.
    pub fn exists(&self, id: u32) -> bool {
        self.owner(id).is_some_and(|owner| ((id & 0xffff) as usize) < owner.entry_count((id >> 16) as u8))
    }

    /// `ResourceEntry.getType`.
    pub fn type_name(&self, id: u32) -> R<Option<String>> {
        let Some(owner) = self.owner(id) else { return Ok(None) };
        let type_id = (id >> 16) & 0xff;
        let Some(index) = type_id.checked_sub(owner.type_offset + 1) else { return Ok(None) };
        Ok(owner.package().type_strings().get(index).map_err(parse_error)?.map(std::borrow::Cow::into_owned))
    }

    /// `ResourceEntry.getName`: the key of the first configuration that defines the entry.
    pub fn name(&self, id: u32) -> R<Option<String>> {
        let Some(owner) = self.owner(id) else { return Ok(None) };
        let index = (id & 0xffff) as usize;
        for res_type in owner.configs((id >> 16) as u8) {
            if let Some(entry) = res_type.entry(index).map_err(parse_error)? {
                return Ok(owner
                    .package()
                    .key_strings()
                    .get(entry.key)
                    .map_err(parse_error)?
                    .map(std::borrow::Cow::into_owned));
            }
        }
        Ok(None)
    }

    /// The non-null entries of a resource, in configuration order.
    pub fn entries(&self, id: u32) -> R<Vec<Entry<'_>>> {
        let Some(owner) = self.owner(id) else { return Ok(Vec::new()) };
        let index = (id & 0xffff) as usize;
        let mut entries = Vec::new();
        for res_type in owner.configs((id >> 16) as u8) {
            let Some(entry) = res_type.entry(index).map_err(parse_error)? else { continue };
            entries.push(Entry { resource_id: id, config: res_type.config(), value: entry_kind(entry), owner });
        }
        Ok(entries)
    }

    /// The global string pool string `index`, as ARSCLib's `StringItem.getXml` shows it.
    pub fn string_xml(&self, index: u32) -> R<Option<String>> {
        let Some(text) = self.table.get_string(index).map_err(parse_error)? else { return Ok(None) };
        let pool = self.pool_layout()?;
        if index >= pool.style_count {
            return Ok(Some(text.into_owned()));
        }
        let spans = pool.spans(&self.raw, index)?;
        match spans.as_slice() {
            [] => Ok(Some(text.into_owned())),
            [span] => Ok(Some(self.render_span(&text, span)?)),
            _ => Err(malformed("unexpected table layout")),
        }
    }

    fn pool_layout(&self) -> R<PoolLayout> {
        let bytes = self.raw.as_bytes();
        let header_size = usize::from(u16_at(bytes, 2).ok_or_else(|| malformed("unexpected table layout"))?);
        let base = header_size;
        let string_count = u32_at(bytes, base + 8).ok_or_else(|| malformed("unexpected table layout"))? as usize;
        let style_count = u32_at(bytes, base + 12).ok_or_else(|| malformed("unexpected table layout"))? as usize;
        let pool_header = usize::from(u16_at(bytes, base + 2).ok_or_else(|| malformed("unexpected table layout"))?);
        let styles_start = u32_at(bytes, base + 24).ok_or_else(|| malformed("unexpected table layout"))? as usize;
        Ok(PoolLayout {
            style_count: style_count as u32,
            offsets: base + pool_header + string_count * 4,
            styles: base + styles_start,
        })
    }

    /// One span of a string as `StyleSpanEventSet` renders it into XML text.
    fn render_span(&self, text: &str, span: &Span) -> R<String> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let length = units.len() as u64;
        let (first, last) = (u64::from(span.first), u64::from(span.last));
        if span.first > i32::MAX as u32 || span.last > i32::MAX as u32 {
            return Err(malformed("unexpected table layout"));
        }
        if first >= length + 1 || last >= length + 1 {
            return Ok(text.to_string());
        }
        let tag = self.table.get_string(span.name).map_err(parse_error)?.ok_or_else(|| malformed("unexpected table layout"))?;
        let name = split_tag_name(&tag);
        if name.contains(':') || name.is_empty() {
            return Err(malformed("unexpected table layout"));
        }
        let attributes = decode_span_attributes(split_attribute(&tag).as_deref());
        let mut open = format!("<{name}");
        for (key, value) in &attributes {
            open.push_str(&format!(" {key}=\"{value}\""));
        }
        let piece = |from: usize, to: usize| String::from_utf16_lossy(&units[from..to]);
        let (first, last) = (first as usize, last as usize);
        Ok(if first >= last {
            format!("{}{open} />{}", piece(0, first), piece(first, units.len()))
        } else {
            let end = (last + 1).min(units.len());
            format!(
                "{}{open}>{}</{name}>{}",
                piece(0, first),
                piece(first, end),
                piece(end, units.len())
            )
        })
    }

    /// The plain text of global string `index`, without style markup.
    pub fn string_plain(&self, index: u32) -> R<Option<String>> {
        Ok(self.table.get_string(index).map_err(parse_error)?.map(std::borrow::Cow::into_owned))
    }
}

/// The `typeIdOffset` of the `index`th package chunk of a table.
fn package_type_offset(bytes: &[u8], index: usize) -> Option<u32> {
    let mut at = usize::from(u16_at(bytes, 2)?);
    let mut seen = 0usize;
    while at + 8 <= bytes.len() {
        let kind = u16_at(bytes, at)?;
        let size = u32_at(bytes, at + 4)? as usize;
        if kind == 0x0200 {
            if seen == index {
                return u32_at(bytes, at + 284);
            }
            seen += 1;
        }
        if size == 0 {
            return None;
        }
        at += size;
    }
    None
}

fn entry_kind(entry: ResEntry) -> EntryKind {
    match entry.value {
        EntryValue::Simple(value) => EntryKind::Scalar(value),
        EntryValue::Complex { parent, entries } => EntryKind::Complex {
            parent,
            items: entries.into_iter().map(|item| MapItem { name_id: item.name, value: item.value }).collect(),
        },
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

struct PoolLayout {
    style_count: u32,
    /// Start of the style offset array.
    offsets: usize,
    /// Start of the style data.
    styles: usize,
}

struct Span {
    name: u32,
    first: u32,
    last: u32,
}

impl PoolLayout {
    fn spans(&self, raw: &reseam_apk::Bytes, index: u32) -> R<Vec<Span>> {
        let bytes = raw.as_bytes();
        let offset = u32_at(bytes, self.offsets + index as usize * 4).ok_or_else(|| malformed("unexpected table layout"))? as usize;
        let mut at = self.styles + offset;
        let mut spans = Vec::new();
        loop {
            let name = u32_at(bytes, at).ok_or_else(|| malformed("unexpected table layout"))?;
            if name == u32::MAX {
                return Ok(spans);
            }
            spans.push(Span {
                name,
                first: u32_at(bytes, at + 4).ok_or_else(|| malformed("unexpected table layout"))?,
                last: u32_at(bytes, at + 8).ok_or_else(|| malformed("unexpected table layout"))?,
            });
            at += 12;
        }
    }
}

/// `Span.splitTagName`.
fn split_tag_name(raw: &str) -> String {
    let at = raw.find(';').or_else(|| raw.find(' '));
    match at {
        Some(at) => raw[..at].to_string(),
        None => raw.to_string(),
    }
}

/// `Span.splitAttribute`.
fn split_attribute(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let raw = if raw.starts_with(' ') { raw.trim() } else { raw };
    let semicolon = raw.find(';');
    let space = raw.find(' ');
    let at = match (semicolon, space) {
        (None, space) => space,
        (Some(semicolon), Some(space)) if space < semicolon => Some(space),
        (semicolon, _) => semicolon,
    }?;
    let rest = &raw[at + 1..];
    (!rest.is_empty()).then(|| rest.to_string())
}

/// `SpanAttributesDecoder`: `name=value;name=value` pairs, where a part that does not start a
/// new pair continues the previous value.
fn decode_span_attributes(encoded: Option<&str>) -> Vec<(String, String)> {
    let Some(encoded) = encoded else { return Vec::new() };
    let chars: Vec<char> = encoded.chars().collect();
    let length = chars.len();
    let mut attributes: Vec<(String, String)> = Vec::new();
    let mut index = 0usize;
    let is_name = |name: &str, last: Option<&(String, String)>| -> bool {
        let mut chars = name.chars();
        let Some(first) = chars.next() else { return false };
        if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        !last.is_some_and(|(previous, _)| name < previous.as_str())
    };
    loop {
        // pickAttributeName
        let mut name = None;
        for i in index..length.saturating_sub(1) {
            if chars[i] == '=' {
                let candidate: String = chars[index..i].iter().collect();
                if is_name(&candidate, attributes.last()) {
                    index = i + 1;
                    name = Some(candidate);
                }
                break;
            }
        }
        // pickAttributeValue
        let mut value = None;
        for i in index..length.saturating_sub(1) {
            if chars[i] == ';' {
                value = Some(chars[index..i].iter().collect::<String>());
                index = i + 1;
                break;
            }
        }
        if value.is_none() && index < length {
            value = Some(chars[index..].iter().collect::<String>());
            index = length;
        }
        match (name, value) {
            (None, None) => return attributes,
            (Some(name), Some(value)) => attributes.push((name, value)),
            (name, value) => {
                let Some(last) = attributes.last_mut() else {
                    return vec![("raw_style_tag_attribute".to_string(), encoded.to_string())];
                };
                last.1.push(';');
                match (name, value) {
                    (None, Some(value)) => last.1.push_str(&value),
                    (Some(name), None) => {
                        last.1.push_str(&name);
                        last.1.push('=');
                    }
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Configurations.
// ---------------------------------------------------------------------------------------------

/// The configuration bytes ARSCLib compares: everything after the size field.
fn value_bytes(config: &[u8]) -> &[u8] {
    config.get(4..).unwrap_or(&[])
}

fn trim_trailing_zeros(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
    &bytes[..end]
}

pub fn is_default(config: &[u8]) -> bool {
    value_bytes(config).iter().all(|&b| b == 0)
}

pub fn same_config(a: &[u8], b: &[u8]) -> bool {
    trim_trailing_zeros(value_bytes(a)) == trim_trailing_zeros(value_bytes(b))
}

/// `ResConfig.isEqualOrMoreSpecificThan`.
pub fn more_specific(config: &[u8], other: &[u8]) -> bool {
    if is_default(other) {
        return true;
    }
    let bytes = trim_trailing_zeros(value_bytes(config));
    let other = trim_trailing_zeros(value_bytes(other));
    if other.len() > bytes.len() {
        return false;
    }
    other.iter().zip(bytes).all(|(&o, &b)| o == 0 || o == b)
}

fn byte_at(config: &[u8], offset: usize) -> u8 {
    value_bytes(config).get(offset).copied().unwrap_or(0)
}

fn word_at(config: &[u8], offset: usize) -> u16 {
    u16::from(byte_at(config, offset)) | u16::from(byte_at(config, offset + 1)) << 8
}

pub fn region_is_null(config: &[u8]) -> bool {
    let (first, second) = (byte_at(config, 6), byte_at(config, 7));
    !(first & 128 != 0 || (first != 0 && second != 0))
}

/// A copy of `config` without its region, script and variant.
pub fn without_region(config: &[u8]) -> Vec<u8> {
    let mut copy = config.to_vec();
    for (start, end) in [(6, 8), (32, 36), (36, 44)] {
        for at in start..end {
            if let Some(byte) = copy.get_mut(4 + at) {
                *byte = 0;
            }
        }
    }
    copy
}

fn unpack_language_or_region(first: u8, second: u8, base: char) -> Option<String> {
    let chars: Vec<char> = if first & 128 != 0 {
        let a = second & 31;
        let b = ((second & 224) >> 5) + ((first & 3) << 3);
        let c = (first & 124) >> 2;
        vec![char::from(a.wrapping_add(base as u8)), char::from(b.wrapping_add(base as u8)), char::from(c.wrapping_add(base as u8))]
    } else if first != 0 && second != 0 {
        vec![char::from(first), char::from(second)]
    } else {
        return None;
    };
    Some(chars.into_iter().collect())
}

fn flag_name(value: u32, mask: u32, names: &[(u32, &'static str)]) -> Option<&'static str> {
    let value = value & mask;
    names.iter().find(|(flag, _)| *flag == value).map(|(_, name)| *name)
}

/// Trailing-zero-trimmed text of `bytes`, or `None` when all are zero (`getLocaleScriptChars`).
fn trimmed_text(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().rposition(|&b| b != 0)? + 1;
    Some(bytes[..end].iter().map(|&b| char::from(b)).collect())
}

/// `ResConfig.getQualifiers`; unknown trailing bytes are not rendered, so they are refused.
pub fn qualifiers(config: &[u8]) -> R<String> {
    if is_default(config) {
        return Ok(String::new());
    }
    if value_bytes(config).iter().skip(48).any(|&b| b != 0) {
        // Unknown trailing bytes are rendered by ARSCLib in a form not reproduced here.
        return Err(malformed("unexpected table layout"));
    }
    let mut out = String::new();
    let number = |out: &mut String, prefix: &str, value: u32| {
        if value != 0 {
            out.push('-');
            out.push_str(prefix);
            out.push_str(&value.to_string());
        }
    };
    number(&mut out, "mcc", u32::from(word_at(config, 0)));
    number(&mut out, "mnc", u32::from(word_at(config, 2)));
    let language = unpack_language_or_region(byte_at(config, 4), byte_at(config, 5), 'a');
    let region = unpack_language_or_region(byte_at(config, 6), byte_at(config, 7), '0');
    let script = trimmed_text(value_bytes(config).get(32..36).unwrap_or(&[]))
        .map(|text| pad(text, 3, '#'));
    let variant = trimmed_text(value_bytes(config).get(36..44).unwrap_or(&[]))
        .map(|text| pad(text, 5, '#').to_uppercase());
    if language.is_some() || region.is_some() {
        let separator = if script.is_some() || variant.is_some() || region.as_ref().is_some_and(|r| r.chars().count() == 3) {
            out.push_str("-b");
            '+'
        } else {
            '-'
        };
        if let Some(language) = &language {
            out.push(separator);
            out.push_str(language);
        }
        if let Some(region) = &region {
            out.push(separator);
            if region.chars().count() == 2 {
                out.push('r');
            }
            out.push_str(region);
        }
        if let Some(script) = &script {
            out.push(separator);
            out.push_str(script);
        }
        if let Some(variant) = &variant {
            out.push(separator);
            out.push_str(variant);
        }
    }
    let layout = u32::from(byte_at(config, 24));
    let ui_mode = u32::from(byte_at(config, 25));
    let layout2 = u32::from(byte_at(config, 44));
    let color_mode = u32::from(byte_at(config, 45));
    let flag = |out: &mut String, name: Option<&'static str>| {
        if let Some(name) = name {
            out.push('-');
            out.push_str(name);
        }
    };
    flag(&mut out, flag_name(u32::from(byte_at(config, 15)), 3, &[(1, "neuter"), (2, "feminine"), (3, "masculine")]));
    flag(&mut out, flag_name(layout, 192, &[(64, "ldltr"), (128, "ldrtl")]));
    let dp = |out: &mut String, prefix: &str, value: u16| {
        if value != 0 {
            out.push('-');
            out.push_str(prefix);
            out.push_str(&value.to_string());
            out.push_str("dp");
        }
    };
    dp(&mut out, "sw", word_at(config, 26));
    dp(&mut out, "w", word_at(config, 28));
    dp(&mut out, "h", word_at(config, 30));
    flag(&mut out, flag_name(layout, 15, &[(1, "small"), (2, "normal"), (3, "large"), (4, "xlarge")]));
    flag(&mut out, flag_name(layout, 48, &[(16, "notlong"), (32, "long")]));
    flag(&mut out, flag_name(layout2, 3, &[(1, "notround"), (2, "round")]));
    flag(&mut out, flag_name(color_mode, 3, &[(1, "nowidecg"), (2, "widecg")]));
    flag(&mut out, flag_name(color_mode, 12, &[(4, "lowdr"), (8, "highdr")]));
    flag(&mut out, flag_name(u32::from(byte_at(config, 8)), 15, &[(1, "port"), (2, "land"), (3, "square")]));
    flag(
        &mut out,
        flag_name(
            ui_mode,
            15,
            &[
                (1, "normal"),
                (2, "desk"),
                (3, "car"),
                (4, "television"),
                (5, "appliance"),
                (6, "watch"),
                (7, "vrheadset"),
                (11, "godzillaui"),
                (12, "smallui"),
                (13, "mediumui"),
                (14, "largeui"),
                (15, "hugeui"),
            ],
        ),
    );
    flag(&mut out, flag_name(ui_mode, 48, &[(16, "notnight"), (32, "night")]));
    let density = word_at(config, 10);
    if density != 0 {
        out.push('-');
        let known = [
            (120, "ldpi"),
            (160, "mdpi"),
            (213, "tvdpi"),
            (240, "hdpi"),
            (320, "xhdpi"),
            (480, "xxhdpi"),
            (640, "xxxhdpi"),
            (65534, "anydpi"),
            (65535, "nodpi"),
        ];
        match known.iter().find(|(flag, _)| *flag == density) {
            Some((_, name)) => out.push_str(name),
            None => out.push_str(&format!("{density}dpi")),
        }
    }
    flag(&mut out, flag_name(u32::from(byte_at(config, 9)), 15, &[(1, "notouch"), (2, "stylus"), (3, "finger")]));
    let input = u32::from(byte_at(config, 14));
    flag(&mut out, flag_name(input, 3, &[(1, "keysexposed"), (2, "keyshidden"), (3, "keyssoft")]));
    flag(&mut out, flag_name(u32::from(byte_at(config, 12)), 15, &[(1, "nokeys"), (2, "qwerty"), (3, "12key")]));
    flag(&mut out, flag_name(input, 12, &[(4, "navexposed"), (8, "navhidden")]));
    flag(
        &mut out,
        flag_name(u32::from(byte_at(config, 13)), 15, &[(1, "nonav"), (2, "dpad"), (3, "trackball"), (4, "wheel")]),
    );
    let (width, height) = (word_at(config, 16), word_at(config, 18));
    if width != 0 || height != 0 {
        out.push_str(&format!("-{width}x{height}"));
    }
    number(&mut out, "v", u32::from(word_at(config, 20)));
    Ok(out)
}

fn pad(text: String, min: usize, fill: char) -> String {
    let length = text.chars().count();
    if length >= min { text } else { text + &fill.to_string().repeat(min - length) }
}

/// `configLabel` of `ResolveResource.kt`.
pub fn config_label(config: &[u8]) -> R<String> {
    let qualifiers = qualifiers(config)?;
    let trimmed = qualifiers.trim_start_matches('-');
    Ok(if trimmed.is_empty() { "()".to_string() } else { format!("({trimmed})") })
}

// ---------------------------------------------------------------------------------------------
// Values.
// ---------------------------------------------------------------------------------------------

/// `ValueCoder.decode` for the kinds `renderLiteral` leaves to it.
pub fn decode_scalar(kind: Kind, data: u32) -> Option<String> {
    Some(match kind {
        Kind::Boolean => if data == 0 { "false" } else { "true" }.to_string(),
        Kind::Dec => (data as i32).to_string(),
        Kind::Hex => format!("0x{data:08x}"),
        Kind::Float => javafmt::float_to_string(f32::from_bits(data)),
        Kind::Dimension => decode_complex(false, data),
        Kind::Fraction => decode_complex(true, data),
        _ => return None,
    })
}

/// `ComplexUtil.decodeComplex`.
fn decode_complex(fraction: bool, data: u32) -> String {
    let flag = (data >> 4) & 3;
    let multiplier: f32 = [0.00390625, 3.0517578E-5, 1.1920929E-7, 4.656613E-10][flag as usize];
    let mantissa = (data & 0xffff_ff00) as i32;
    let mut value = mantissa as f32 * multiplier;
    // Radix.formatFloat
    let negative = value < 0.0;
    if negative {
        value = -value;
    }
    let mut scale = 1i32;
    for _ in 0..flag * 2 {
        scale *= 10;
    }
    let scaled = value * scale as f32;
    let mut whole = scaled as i32;
    if scaled - whole as f32 >= 0.5 {
        whole += 1;
    }
    let mut value = whole as f32 / scale as f32;
    if negative {
        value = -value;
    }
    if fraction {
        value *= 100.0;
    }
    let unit = data & 15;
    let unit = if fraction {
        match unit {
            0 => "%",
            1 => "%p",
            _ => "null",
        }
    } else {
        match unit {
            0 => "px",
            1 => "dp",
            2 => "sp",
            3 => "pt",
            4 => "in",
            5 => "mm",
            _ => "null",
        }
    };
    format!("{}{unit}", javafmt::float_to_string(value))
}
