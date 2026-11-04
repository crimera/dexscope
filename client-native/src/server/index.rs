//! Native stand-ins for the `index_*` commands. The native daemon keeps no
//! persistent index; its indexes are in-memory, per cached APK.

use std::fs;

use serde_json::{Value, json};

use super::Ctx;
use super::apk::{self, LoadedApk};
use super::wire::{Args, CommandResult, DispatchResult};

const PERSISTENT: &str = "persistent index: none (native daemon builds in-memory indexes on first use)";

pub fn is_index_command(command: &str) -> bool {
    matches!(command, "index_stats" | "index_list" | "index_verify" | "index_gc" | "index_prewarm")
}

pub fn run(ctx: &Ctx, command: &str, args: &Args) -> CommandResult {
    match command {
        "index_stats" => stats(ctx, args),
        "index_list" => Ok(list(ctx)),
        "index_verify" => Ok(message("verify", "OK: native daemon keeps no persistent index; nothing to verify")),
        "index_gc" => Ok(message(
            "gc",
            "nothing to collect: native daemon keeps no persistent index (old JVM index data is left untouched)",
        )),
        _ => prewarm(ctx, args),
    }
}

fn message(command: &str, text: &str) -> DispatchResult {
    DispatchResult::new(json!({"command": command, "status": "OK", "message": text}), text)
}

fn summary(path: &str, loaded: &LoadedApk) -> Value {
    json!({
        "apk": path,
        "size_bytes": fs::metadata(path).map(|m| m.len()).ok(),
        "dex_count": loaded.entries.len(),
        "class_count": loaded.classes().count(),
    })
}

fn stats(ctx: &Ctx, args: &Args) -> CommandResult {
    let cached = ctx.repo.loaded_apks();
    let Some(name) = args.optional_string(&["apk"])? else {
        let text = format!("{PERSISTENT}\ncached apks: {}", cached.len());
        return Ok(DispatchResult::new(
            json!({"persistent_index": "none", "cached_apks": cached.len(), "message": PERSISTENT}),
            text,
        ));
    };
    let key = apk::resolve(&name)?.to_string_lossy().into_owned();
    let (structured, text) = match cached.iter().find(|(path, _)| *path == key) {
        Some((path, loaded)) => {
            let info = summary(path, loaded);
            let text = format!(
                "cached in memory: yes\ndex files: {}\nclasses: {}\n{PERSISTENT}",
                info["dex_count"], info["class_count"]
            );
            (json!({"apk": path, "cached": true, "info": info, "persistent_index": "none"}), text)
        }
        None => (
            json!({"apk": key, "cached": false, "persistent_index": "none"}),
            format!("cached in memory: no\n{PERSISTENT}"),
        ),
    };
    Ok(DispatchResult::new(structured, text))
}

fn list(ctx: &Ctx) -> DispatchResult {
    let cached = ctx.repo.loaded_apks();
    let entries: Vec<Value> = cached.iter().map(|(path, loaded)| summary(path, loaded)).collect();
    let mut text = format!("{} apk(s) cached in memory", cached.len());
    for entry in &entries {
        let size = entry["size_bytes"].as_u64().map_or(String::new(), |b| format!(" ({b} bytes)"));
        text.push_str(&format!("\n{}{size}", entry["apk"].as_str().unwrap_or("")));
    }
    DispatchResult::new(json!({"persistent_index": "none", "apks": entries}), text)
}

fn prewarm(ctx: &Ctx, args: &Args) -> CommandResult {
    let name = args.required_string(&["apk"])?;
    let scopes = args.optional_string_list("scopes")?.unwrap_or_default();
    let loaded = ctx.repo.load(&name)?;
    let mut text = format!(
        "OK: loaded {} into the in-memory cache ({} dex files, {} classes)",
        loaded.apk,
        loaded.entries.len(),
        loaded.classes().count()
    );
    if !scopes.is_empty() {
        text.push_str(&format!("\nnote: scopes are ignored by the native daemon: {}", scopes.join(", ")));
    }
    let structured = json!({"apk": loaded.apk, "status": "OK", "ignored_scopes": scopes, "message": text});
    Ok(DispatchResult::new(structured, text))
}
