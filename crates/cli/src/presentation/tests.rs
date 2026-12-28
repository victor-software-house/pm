//! Tests for `pm` reports and exit codes.

use std::{collections::BTreeMap, path::PathBuf};

use ctl_core::prelude::{Outcome, Present as _};
use pm_sdk::{
    ListEntry, ListOutcome, OutdatedEntry, PackageStatus, StorePresence, UpdateEntry,
    UpdateOutcome, UpdateStatus, VerifyEntry, VerifyOutcome,
};
use pm_store::{GcReport, StoreStatus};

use super::{
    EnvReport, InitReport, ListReport, LockReport, OutdatedReport, PathReport, Report,
    StoreGcReport, StoreStatusReport, SyncCheckReport, SyncReport, UpdateReport, VerifyReport,
};
use crate::cli::EnvShell;

fn check_cases(cases: Vec<(Report, Outcome)>) {
    for (report, expected_outcome) in cases {
        let _doc = report.present();
        assert_eq!(report.outcome(), expected_outcome);
    }
}

#[test]
fn renders_workspace_and_sync_reports() {
    let mut env_vars = BTreeMap::new();
    env_vars.insert("NU_LIB_DIRS".to_owned(), "/tmp/nu".to_owned());

    check_cases(vec![
        (
            Report::Init(InitReport {
                manifest_path: "/tmp/pm.toml".to_owned(),
                layout: "state".to_owned(),
                created: true,
            }),
            Outcome::Success,
        ),
        (
            Report::Lock(LockReport {
                lockfile_path: "/tmp/pm.lock".to_owned(),
                package_count: 1,
            }),
            Outcome::Success,
        ),
        (
            Report::Sync(SyncReport {
                root_dir: "/tmp/env".to_owned(),
                package_count: 1,
                link_count: 1,
                fetched_count: 0,
                env_vars: env_vars.clone(),
            }),
            Outcome::Success,
        ),
        (
            Report::SyncCheck(SyncCheckReport {
                ok: true,
                root_dir: "/tmp/env".to_owned(),
                issues: Vec::new(),
            }),
            Outcome::Success,
        ),
        (
            Report::SyncCheck(SyncCheckReport {
                ok: false,
                root_dir: "/tmp/env".to_owned(),
                issues: vec!["missing symlink".to_owned()],
            }),
            Outcome::Error,
        ),
        (
            Report::Env(EnvReport {
                shell: EnvShell::Sh,
                root_dir: "/tmp/env".to_owned(),
                vars: env_vars,
                text: "export NU_LIB_DIRS='/tmp/nu'".to_owned(),
            }),
            Outcome::Success,
        ),
        (
            Report::Path(PathReport {
                path: "/tmp/env/nu".to_owned(),
            }),
            Outcome::Success,
        ),
    ]);
}

#[test]
fn renders_outdated_update_and_list_reports() {
    check_cases(vec![
        (
            Report::Outdated(OutdatedReport {
                outdated_count: 0,
                check: true,
                packages: Vec::new(),
            }),
            Outcome::Success,
        ),
        (
            Report::Outdated(OutdatedReport {
                outdated_count: 1,
                check: true,
                packages: vec![
                    OutdatedEntry::builder()
                        .package("pkg".to_owned())
                        .current("1.0.0".to_owned())
                        .latest("2.0.0".to_owned())
                        .status(PackageStatus::Outdated)
                        .build(),
                ],
            }),
            Outcome::Error,
        ),
        (
            Report::Update(UpdateReport(UpdateOutcome {
                dry_run: true,
                updated_count: 1,
                packages: vec![
                    UpdateEntry::builder()
                        .package("pkg".to_owned())
                        .from("1.0.0".to_owned())
                        .to("2.0.0".to_owned())
                        .status(UpdateStatus::WouldUpdate)
                        .build(),
                ],
            })),
            Outcome::Success,
        ),
        (
            Report::List(ListReport(ListOutcome {
                locked: false,
                packages: Vec::new(),
            })),
            Outcome::Success,
        ),
        (
            Report::List(ListReport(ListOutcome {
                locked: true,
                packages: vec![
                    ListEntry::builder()
                        .package("pkg".to_owned())
                        .projection("nu".to_owned())
                        .mount("pkg".to_owned())
                        .version("1.0.0".to_owned())
                        .store(StorePresence::Present)
                        .tree_blake3("abc".to_owned())
                        .build(),
                ],
            })),
            Outcome::Success,
        ),
    ]);
}

#[test]
fn renders_verify_and_store_reports() {
    check_cases(vec![
        (
            Report::Verify(VerifyReport(VerifyOutcome {
                verified_count: 1,
                failed_count: 1,
                packages: vec![
                    VerifyEntry {
                        package: "ok".to_owned(),
                        tree_blake3: "aaa".to_owned(),
                        ok: true,
                        detail: "verified".to_owned(),
                    },
                    VerifyEntry {
                        package: "bad".to_owned(),
                        tree_blake3: "bbb".to_owned(),
                        ok: false,
                        detail: "hash mismatch".to_owned(),
                    },
                ],
            })),
            Outcome::Error,
        ),
        (
            Report::StoreStatus(StoreStatusReport(
                StoreStatus::builder()
                    .store_dir(PathBuf::from("/tmp/store"))
                    .tree_count(2)
                    .total_bytes(100)
                    .live_root_count(1)
                    .live_tree_count(1)
                    .unreferenced_tree_count(1)
                    .reclaimable_bytes(50)
                    .build(),
            )),
            Outcome::Success,
        ),
        (
            Report::StoreGc(StoreGcReport {
                dry_run: false,
                report: GcReport {
                    removed_trees: vec!["deadbeef".to_owned()],
                    reclaimed_bytes: 50,
                    pruned_roots: 1,
                    live_trees: 1,
                },
            }),
            Outcome::Success,
        ),
    ]);
}
