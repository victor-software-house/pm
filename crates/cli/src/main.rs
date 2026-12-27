//! Thin CLI entrypoint for `pm`.

use ctl_core::prelude::ExitCode;
#[cfg(target_env = "musl")]
use mimalloc::MiMalloc;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    pm_cli::run()
}
