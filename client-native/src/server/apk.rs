//! APK identity, loading, and the per-process LRU of parsed DEX files.
//!
//! Ports `ApkPathResolver` and the loading half of `DexRepository`: one APK
//! exposes one class namespace built from every DEX entry in sorted entry-name
//! order, and the first entry that defines a descriptor owns it.

use super::wire::{Failure, safe_message};
use reseam_dex::{DexFile, Loading, ParseOptions, Verification, parse_owned};
use serde_json::json;
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

pub const DEFAULT_MAX_CACHED_APKS: usize = 2;
pub const MAX_CACHED_APKS: usize = 4;
const DEFAULT_MAX_DEX_ENTRIES: usize = 4096;
const DEFAULT_MAX_CLASSES: usize = 1_000_000;
const DEX_MAGIC: &[u8; 4] = b"dex\n";

/// Lexically normalizes an APK identity against the daemon's working directory.
pub fn normalize(apk: &str) -> Result<String, Failure> {
    let trimmed = apk.trim();
    if apk.trim().is_empty() || trimmed == "." || trimmed == ".." {
        return Err(invalid_identity(apk));
    }
    let raw = Path::new(apk);
    let absolute = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(raw)
    };
    let mut normalized = PathBuf::from("/");
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized.to_string_lossy().into_owned())
}

/// Normalizes and validates `apk` as a readable regular file reached without
/// user-controlled symlinks.
pub fn resolve(apk: &str) -> Result<PathBuf, Failure> {
    let path = resolve_no_follow_ancestors(Path::new(&normalize(apk)?), apk)?;
    let metadata = fs::symlink_metadata(&path).map_err(|_| not_found(apk))?;
    if !metadata.file_type().is_file() {
        return Err(not_found(apk));
    }
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| not_found(apk))?;
    // SAFETY: `c_path` is a valid NUL-terminated string for the duration of the call.
    if unsafe { libc::access(c_path.as_ptr(), libc::R_OK) } != 0 {
        return Err(Failure::new(
            "APK_NOT_READABLE",
            format!("APK '{apk}' is not readable."),
            "Check permissions or replace the APK at the supplied path.",
        ));
    }
    Ok(path)
}

fn resolve_no_follow_ancestors(candidate: &Path, original: &str) -> Result<PathBuf, Failure> {
    let mut current = PathBuf::from("/");
    let parts: Vec<_> = candidate.components().filter(|c| matches!(c, Component::Normal(_))).collect();
    for (index, part) in parts.iter().enumerate() {
        current.push(part);
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            for rest in &parts[index + 1..] {
                current.push(rest);
            }
            return Ok(current);
        };
        if metadata.file_type().is_symlink() {
            if !is_trusted_system_alias(&current) {
                return Err(Failure::new(
                    "APK_NOT_FOUND",
                    format!("APK '{original}' uses a symlinked path component and was rejected."),
                    "Provide a regular APK path without user-controlled symlink components.",
                ));
            }
            current = fs::canonicalize(&current).map_err(|_| {
                Failure::new(
                    "APK_NOT_FOUND",
                    format!("APK '{original}' could not resolve its system path alias."),
                    "Provide an existing readable APK/container path on disk.",
                )
            })?;
        }
    }
    Ok(current)
}

/// A root-owned top-level alias such as macOS `/tmp -> /private/tmp`.
pub fn is_trusted_system_alias(alias: &Path) -> bool {
    if alias.parent() != Some(Path::new("/")) {
        return false;
    }
    let (Ok(link), Ok(target_path)) = (fs::symlink_metadata(alias), fs::canonicalize(alias)) else {
        return false;
    };
    let (Ok(target), Ok(root)) = (fs::symlink_metadata(&target_path), fs::symlink_metadata("/")) else {
        return false;
    };
    link.file_type().is_symlink()
        && target.is_dir()
        && link.uid() == 0
        && target.uid() == 0
        && root.permissions().mode() & 0o022 == 0
}

fn invalid_identity(apk: &str) -> Failure {
    let shown: String = apk.chars().take(500).collect();
    Failure::new(
        "INVALID_ARGUMENT",
        "apk must be a non-empty absolute or relative path; '.' and '..' are not valid APK identities.",
        "Provide a path such as /data/sample.apk or ./sample.apk.",
    )
    .diagnostics(json!({ "apk": shown }))
}

fn not_found(apk: &str) -> Failure {
    Failure::new(
        "APK_NOT_FOUND",
        format!("APK '{apk}' was not found or is not a regular file."),
        "Provide an existing readable APK/container path on disk.",
    )
}

/// One parsed DEX entry of an APK.
pub struct DexEntry {
    pub name: String,
    pub dex: DexFile,
}

/// A class in the unified namespace: which entry, and its index in that entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassRef {
    pub entry: usize,
    pub index: usize,
}

pub struct LoadedApk {
    /// The normalized path the request named.
    pub apk: String,
    pub entries: Vec<DexEntry>,
    by_descriptor: OnceLock<HashMap<String, Vec<ClassRef>>>,
    extensions: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl LoadedApk {
    /// Every class in namespace order: entries sorted by name, then file order.
    pub fn classes(&self) -> impl Iterator<Item = ClassRef> + '_ {
        self.entries
            .iter()
            .enumerate()
            .flat_map(|(entry, dex)| (0..dex.dex.classes().len()).map(move |index| ClassRef { entry, index }))
    }

    pub fn dex(&self, class: ClassRef) -> &DexFile {
        &self.entries[class.entry].dex
    }

    pub fn entry_name(&self, class: ClassRef) -> &str {
        &self.entries[class.entry].name
    }

    pub fn descriptor(&self, class: ClassRef) -> String {
        let dex = self.dex(class);
        dex.type_descriptor(dex.classes().header(class.index).class_type).into_owned()
    }

    /// Every definition of `descriptor`, in namespace order.
    pub fn find_classes(&self, descriptor: &str) -> &[ClassRef] {
        self.by_descriptor
            .get_or_init(|| {
                let mut map: HashMap<String, Vec<ClassRef>> = HashMap::new();
                for class in self.classes() {
                    map.entry(self.descriptor(class)).or_default().push(class);
                }
                map
            })
            .get(descriptor)
            .map_or(&[], Vec::as_slice)
    }

    /// A per-APK derived structure (an index a command builds once), keyed by its type.
    /// It lives as long as the APK stays in the LRU. `init` runs under the lock, so
    /// concurrent first requests build it once.
    pub fn cached<T: Any + Send + Sync>(&self, init: impl FnOnce(&Self) -> T) -> Arc<T> {
        let mut extensions = self.extensions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = extensions.entry(TypeId::of::<T>()).or_insert_with(|| Arc::new(init(self)));
        Arc::clone(entry).downcast::<T>().unwrap_or_else(|_| unreachable!("extension keyed by its own TypeId"))
    }

    /// The DEX entry that owns `descriptor`: the first one defining it.
    pub fn dex_entry_for_class(&self, descriptor: &str) -> Option<&str> {
        self.find_classes(descriptor).first().map(|class| self.entry_name(*class))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    dev: u64,
    ino: u64,
}

fn stamp(path: &Path) -> Result<Stamp, Failure> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Failure::new(
            "APK_NOT_READABLE",
            format!("Could not read APK metadata for '{}': {}", path.display(), safe_message(&error.to_string())),
            "Check the APK path and permissions, then retry.",
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(Failure::new(
            "APK_NOT_READABLE",
            format!("Could not read APK metadata for '{}': APK is not a regular file", path.display()),
            "Check the APK path and permissions, then retry.",
        ));
    }
    Ok(Stamp {
        size: metadata.size(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// The LRU of loaded APKs. Loads are serialized, like the `@Synchronized`
/// Kotlin repository; a loaded APK is shared read-only across requests.
pub struct Repository {
    max_cached: usize,
    cache: Mutex<Vec<(String, Stamp, Arc<LoadedApk>)>>,
}

impl Repository {
    pub fn new(max_cached: usize) -> Self {
        Self { max_cached: max_cached.clamp(1, MAX_CACHED_APKS), cache: Mutex::new(Vec::new()) }
    }

    pub fn configured_max_cached() -> usize {
        std::env::var("DEXSCOPE_MAX_CACHED_APKS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| (1..=MAX_CACHED_APKS).contains(value))
            .unwrap_or(DEFAULT_MAX_CACHED_APKS)
    }

    pub fn load(&self, apk: &str) -> Result<Arc<LoadedApk>, Failure> {
        let path = resolve(apk)?;
        let key = path.to_string_lossy().into_owned();
        let before = stamp(&path)?;
        let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(position) = cache.iter().position(|(cached, _, _)| *cached == key) {
            let entry = cache.remove(position);
            if entry.1 == before {
                let loaded = Arc::clone(&entry.2);
                cache.insert(0, entry);
                return Ok(loaded);
            }
        }

        let loaded = Arc::new(load_container(&path, apk)?);
        if stamp(&path)? != before {
            return Err(Failure::new(
                "APK_CHANGED_DURING_LOAD",
                format!("APK '{apk}' changed while its DEX entries were being loaded."),
                "Wait for the APK write to complete, then retry.",
            )
            .retryable(true));
        }
        cache.insert(0, (key, before, Arc::clone(&loaded)));
        cache.truncate(self.max_cached);
        Ok(loaded)
    }

    /// The cached `(resolved path, loaded APK)` pairs in LRU order, most recently used first.
    pub fn loaded_apks(&self) -> Vec<(String, Arc<LoadedApk>)> {
        let cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.iter().map(|(key, _, apk)| (key.clone(), Arc::clone(apk))).collect()
    }

    pub fn clear(&self) {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }
}

fn parse_options() -> ParseOptions {
    ParseOptions {
        checksum: Verification::Skip,
        signature: Verification::Skip,
        classes: Loading::Deferred,
        debug_info: Loading::Deferred,
        annotations: Loading::Deferred,
        ..ParseOptions::default()
    }
}

fn configured_limit(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|value| value.parse::<usize>().ok()).filter(|v| *v > 0).unwrap_or(default)
}

fn parse_failed(apk: &str, detail: &str) -> Failure {
    Failure::new(
        "DEX_PARSE_FAILED",
        format!("Could not parse DEX entries in APK '{apk}': {}", safe_message(detail)),
        "Replace or re-obtain the APK, then retry the search.",
    )
}

fn input_too_large(limit: &str, value: usize, observed: usize) -> Failure {
    Failure::new(
        "INDEX_INPUT_TOO_LARGE",
        format!("APK exceeds the configured {limit} limit of {value} (observed at least {observed})."),
        "Use an APK within the configured bounded input limits, then retry.",
    )
    .diagnostics(json!({ "limit": limit, "limit_value": value, "observed_at_least": observed }))
}

fn no_dex(apk: &str) -> Failure {
    Failure::new(
        "NO_DEX",
        format!("APK '{apk}' does not contain DEX entries."),
        "Use an APK containing readable classes.dex entries.",
    )
}

fn load_container(path: &Path, apk: &str) -> Result<LoadedApk, Failure> {
    let max_entries = configured_limit("DEXSCOPE_INDEX_MAX_DEX_ENTRIES", DEFAULT_MAX_DEX_ENTRIES);
    let max_classes = configured_limit("DEXSCOPE_INDEX_MAX_CLASSES", DEFAULT_MAX_CLASSES);
    let mut file = File::open(path).map_err(|error| parse_failed(apk, &error.to_string()))?;
    let mut magic = [0u8; 4];
    let is_raw_dex = file.read_exact(&mut magic).is_ok() && &magic == DEX_MAGIC;

    let mut buffers: Vec<(String, Vec<u8>)> = Vec::new();
    if is_raw_dex {
        let bytes = fs::read(path).map_err(|error| parse_failed(apk, &error.to_string()))?;
        let name = path.file_name().map_or_else(|| "classes.dex".into(), |n| n.to_string_lossy().into_owned());
        buffers.push((name, bytes));
    } else {
        let mut archive = zip::ZipArchive::new(File::open(path).map_err(|e| parse_failed(apk, &e.to_string()))?)
            .map_err(|error| parse_failed(apk, &error.to_string()))?;
        // dexlib2's ZipDexContainer treats every entry whose content starts with
        // the DEX magic as a DEX entry, whatever its name.
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).map_err(|error| parse_failed(apk, &error.to_string()))?;
            if entry.is_dir() || entry.size() < 0x70 {
                continue;
            }
            let mut head = [0u8; 4];
            if entry.read_exact(&mut head).is_err() || &head != DEX_MAGIC {
                continue;
            }
            if buffers.len() >= max_entries {
                return Err(input_too_large("DEX entries", max_entries, buffers.len() + 1));
            }
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            bytes.extend_from_slice(&head);
            entry.read_to_end(&mut bytes).map_err(|error| {
                Failure::new(
                    "DEX_PARSE_FAILED",
                    format!("Could not read DEX entry '{}' in APK '{apk}': {}", entry.name(), safe_message(&error.to_string())),
                    "Replace or re-obtain the APK, then retry the search.",
                )
            })?;
            buffers.push((entry.name().to_string(), bytes));
        }
    }
    if buffers.is_empty() {
        return Err(no_dex(apk));
    }
    buffers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries = Vec::with_capacity(buffers.len());
    let mut classes = 0usize;
    for (name, bytes) in buffers {
        let dex = parse_owned(bytes, parse_options()).map_err(|error| {
            Failure::new(
                "DEX_PARSE_FAILED",
                format!("Could not parse DEX entry '{name}' in APK '{apk}': {}", safe_message(&error.to_string())),
                "Replace or re-obtain the APK, then retry the search.",
            )
        })?;
        classes += dex.classes().len();
        if classes > max_classes {
            return Err(input_too_large("classes", max_classes, max_classes + 1));
        }
        entries.push(DexEntry { name, dex });
    }
    Ok(LoadedApk { apk: apk.to_string(), entries, by_descriptor: OnceLock::new(), extensions: Mutex::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_lexically() {
        assert_eq!(normalize("/a/./b/../c.apk").unwrap(), "/a/c.apk");
        assert!(normalize(" .. ").is_err());
        assert!(normalize("").is_err());
    }
}
