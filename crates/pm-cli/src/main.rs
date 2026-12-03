//! Thin `pm` command-line entrypoint.

use std::env;
use std::process::ExitCode;

use pm_core::presets;
use pm_fetch::default_resource_prefix;
use pm_store::projection_subdir;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    if matches!(args.next().as_deref(), Some("--version" | "-V")) {
        let nu = presets::nu();
        println!(
            "pm {} ({}:{})",
            env!("CARGO_PKG_VERSION"),
            default_resource_prefix(&nu).unwrap_or("none"),
            projection_subdir(&nu),
        );
        return ExitCode::SUCCESS;
    }
    eprintln!("pm: commands are planned in openspec/changes/asset-package-manager/");
    ExitCode::FAILURE
}
