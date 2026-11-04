use super::{Ctx, wire::{Args, CommandResult}};

pub mod anchor_index;
pub mod anchors;
pub mod check_stability;
pub mod disasm;
pub mod diff_methods;
pub mod dry_run;
pub mod find_references;
pub mod grep_insns;
pub mod inspect_class;
pub mod inspect_method;
pub mod manifest;
pub mod opcodes;
pub mod search_classes;
pub mod stack;
pub mod verify_hook;

pub type Op = fn(&Ctx, &Args) -> CommandResult;

/// Maps a canonical command name to its native handler. Commands not listed here are forwarded to the JVM sidecar.
pub fn lookup(command: &str) -> Option<Op> {
    match command {
        // Native handlers are registered here as each command is ported.
        "find_references" => Some(find_references::find_references),
        "grep_insns" => Some(grep_insns::grep_insns),
        "inspect_class" => Some(inspect_class::inspect_class),
        "inspect_method" => Some(inspect_method::inspect_method),
        "manifest" => Some(manifest::manifest),
        "search_anchors" => Some(anchors::search_anchors),
        "search_classes" => Some(search_classes::search_classes),
        "stack" => Some(stack::stack),
        "verify_hook" => Some(verify_hook::verify_hook),
        _ => None,
    }
}

/// Maps a canonical command name to a handler that answers the whole request itself. These skip the
/// per-APK fan-out of `dispatch_for_apks`, because the command takes its own `apks` list.
pub fn lookup_whole(command: &str) -> Option<Op> {
    match command {
        "check_anchor_stability" => Some(check_stability::check_anchor_stability),
        "diff_methods" => Some(diff_methods::diff_methods),
        "dry_run_fingerprint" => Some(dry_run::dry_run_fingerprint),
        _ => None,
    }
}
