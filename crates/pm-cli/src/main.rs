//! Thin `pm` command-line entrypoint.

use std::env;
use std::process::ExitCode;

use pm_core::presets;
use pm_fetch::default_resource_prefix;
use pm_store::StorePaths;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    if matches!(args.next().as_deref(), Some("--version" | "-V")) {
        let nu = presets::nu();
        let store_label = StorePaths::from_env().map_or_else(
            |_err| "unset".to_owned(),
            |paths| paths.store.display().to_string(),
        );
        println!(
            "pm {} ({}:{}:{store_label})",
            env!("CARGO_PKG_VERSION"),
            default_resource_prefix(&nu).unwrap_or("none"),
            nu.dir,
        );
        return ExitCode::SUCCESS;
    }
    eprintln!("pm: commands are planned in openspec/changes/asset-package-manager/");
    ExitCode::FAILURE
}
