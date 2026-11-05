use super::{Ctx, wire::{Args, CommandResult}};

pub mod analyze_registers;
pub mod anchor_index;
pub mod anchors;
pub mod arsc;
pub mod cfg;
pub mod check_stability;
pub mod ctor_fields;
pub mod disambiguate;
pub mod disasm;
pub mod diff_methods;
pub mod dry_run;
pub mod enum_cases;
pub mod enum_constants;
pub mod find_references;
pub mod find_text;
pub mod grep_insns;
pub mod inspect_class;
pub mod inspect_method;
pub mod introspect_data_class;
pub mod manifest;
pub mod opcodes;
pub mod regex_compat;
pub mod resolve_resource;
pub mod search_classes;
pub mod search_color;
pub mod smali;
pub mod stack;
pub mod test_patch;
pub mod trace_arg;
pub mod verify;
pub mod verify_hook;

pub type Op = fn(&Ctx, &Args) -> CommandResult;

/// Maps a canonical command name to its native handler. Commands not listed here are forwarded to the JVM sidecar.
pub fn lookup(command: &str) -> Option<Op> {
    match command {
        // Native handlers are registered here as each command is ported.
        "analyze_registers" => Some(analyze_registers::analyze_registers),
        "ctor_fields" => Some(ctor_fields::ctor_fields),
        "enum" => Some(enum_constants::enum_constants),
        "find_references" => Some(find_references::find_references),
        "find_text" => Some(find_text::find_text),
        "grep_insns" => Some(grep_insns::grep_insns),
        "inspect_class" => Some(inspect_class::inspect_class),
        "inspect_method" => Some(inspect_method::inspect_method),
        "introspect_data_class" => Some(introspect_data_class::introspect_data_class),
        "manifest" => Some(manifest::manifest),
        "resolve_resource" => Some(resolve_resource::resolve_resource),
        "search_anchors" => Some(anchors::search_anchors),
        "search_classes" => Some(search_classes::search_classes),
        "search_color" => Some(search_color::search_color),
        "stack" => Some(stack::stack),
        "trace_arg" => Some(trace_arg::trace_arg),
        "verify_class" => Some(verify::verify_class),
        "verify_hook" => Some(verify_hook::verify_hook),
        "verify_method" => Some(verify::verify_method),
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
        "smali" => Some(smali::smali),
        "test_patch" => Some(test_patch::test_patch),
        "verify_diff" => Some(verify::verify_diff),
        _ => None,
    }
}
