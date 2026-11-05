use super::{Ctx, wire::{Args, CommandResult}};

pub mod anchor_index;
pub mod anchors;
pub mod arsc;
pub mod check_stability;
pub mod dry_run;
pub mod find_references;
pub mod inspect_class;
pub mod manifest;
pub mod opcodes;
pub mod resolve_resource;
pub mod search_color;
pub mod search_classes;
pub mod smali;

pub type Op = fn(&Ctx, &Args) -> CommandResult;

/// Maps a canonical command name to its native handler. Commands not listed here are forwarded to the JVM sidecar.
pub fn lookup(command: &str) -> Option<Op> {
    match command {
        // Native handlers are registered here as each command is ported.
        "find_references" => Some(find_references::find_references),
        "inspect_class" => Some(inspect_class::inspect_class),
        "manifest" => Some(manifest::manifest),
        "search_anchors" => Some(anchors::search_anchors),
        "resolve_resource" => Some(resolve_resource::resolve_resource),
        "search_classes" => Some(search_classes::search_classes),
        "search_color" => Some(search_color::search_color),
        _ => None,
    }
}

/// Maps a canonical command name to a handler that answers the whole request itself. These skip the
/// per-APK fan-out of `dispatch_for_apks`, because the command takes its own `apks` list.
pub fn lookup_whole(command: &str) -> Option<Op> {
    match command {
        "check_anchor_stability" => Some(check_stability::check_anchor_stability),
        "dry_run_fingerprint" => Some(dry_run::dry_run_fingerprint),
        "smali" => Some(smali::smali),
        _ => None,
    }
}
