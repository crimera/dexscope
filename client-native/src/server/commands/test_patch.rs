//! `test_patch`: validates a patch path and an APK path, then reports that no patch engine exists.
//!
//! Ports `dispatchTestPatch`, `validatePatchPath` and `validateApkPathForPatch`. The command never applies
//! anything: after both paths validate it always answers `PATCH_ENGINE_UNSUPPORTED` (status 501).

use serde_json::json;

use crate::server::Ctx;
use crate::server::apk;
use crate::server::wire::{Args, CommandResult, Failure};

fn validate_patch_path(raw: &str) -> Result<(), Failure> {
    match apk::resolve(raw) {
        Ok(_) => Ok(()),
        Err(failure) => {
            let readable = failure.code == "APK_NOT_READABLE";
            Err(Failure::new(
                match failure.code.as_str() {
                    "INVALID_ARGUMENT" => "PATCH_INVALID_PATH",
                    "APK_NOT_READABLE" => "PATCH_NOT_READABLE",
                    _ => "PATCH_NOT_FOUND",
                },
                "Patch path was not found or is not a regular readable file.",
                if readable {
                    "Check patch file permissions and retry."
                } else {
                    "Provide a regular readable patch file path."
                },
            ))
        }
    }
}

fn validate_apk_path(raw: &str) -> Result<(), Failure> {
    apk::resolve(raw).map(|_| ()).map_err(|_| {
        Failure::new(
            "PATCH_APK_INVALID",
            "APK path is invalid or is not a regular readable file.",
            "Provide a regular readable APK/container path for validation.",
        )
    })
}

/// `test_patch`.
pub fn test_patch(_ctx: &Ctx, args: &Args) -> CommandResult {
    let patch = args.required_string(&["patch"])?;
    validate_patch_path(&patch)?;
    let apk = args.required_string(&["apk"])?;
    validate_apk_path(&apk)?;
    Err(Failure::new(
        "PATCH_ENGINE_UNSUPPORTED",
        "test-patch cannot apply a validated patch: no patch engine is installed in this release.",
        "Apply the patch with the owning tool, then run verify-method or verify-class against the resulting APK. Use diff to compare APK versions.",
    )
    .status(501)
    .diagnostics(json!({
        "patch_engine": "unavailable",
        "patch_path_validated": true,
        "apk_path_validated": true,
        "patch_applied": false,
    })))
}
