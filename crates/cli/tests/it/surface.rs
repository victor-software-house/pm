//! Full CLI surface snapshot suite (`--help`, `skill`, and `describe`) for
//! `pm`.

use ctl_fixture::{SurfaceRunner, surface_snapshot_tests};
use pm_cli::build_app;

surface_snapshot_tests! {
    app: build_app(),
    runner: SurfaceRunner::builder()
        .binary(env!("CARGO_BIN_EXE_pm"))
        .redact_version(env!("CARGO_PKG_VERSION"))
        .build(),
}
