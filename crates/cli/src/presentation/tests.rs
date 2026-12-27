//! Tests for `pm` reports and exit codes.

use std::collections::BTreeMap;

use ctl_core::prelude::{Outcome, Present as _};

use super::{
    EnvReport, InitReport, ListReport, ListRow, LockReport, OutdatedReport, OutdatedRow,
    PathReport, Report, StoreGcReport, StoreStatusReport, SyncCheckReport, SyncReport,
    UpdateReport, UpdateRow, VerifyReport, VerifyRow,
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
                packages: vec![OutdatedRow {
                    package: "pkg".to_owned(),
                    current: "1.0.0".to_owned(),
                    latest: "2.0.0".to_owned(),
                    status: "outdated".to_owned(),
                }],
            }),
            Outcome::Error,
        ),
        (
            Report::Update(UpdateReport {
                dry_run: true,
                updated_count: 1,
                packages: vec![UpdateRow {
                    package: "pkg".to_owned(),
                    from: "1.0.0".to_owned(),
                    to: "2.0.0".to_owned(),
                    status: "would-update".to_owned(),
                }],
            }),
            Outcome::Success,
        ),
        (
            Report::List(ListReport {
                locked: false,
                packages: Vec::new(),
            }),
            Outcome::Success,
        ),
        (
            Report::List(ListReport {
                locked: true,
                packages: vec![ListRow {
                    package: "pkg".to_owned(),
                    projection: "nu".to_owned(),
                    mount: "pkg".to_owned(),
                    version: "1.0.0".to_owned(),
                    store: "present".to_owned(),
                    tree_blake3: "abc".to_owned(),
                }],
            }),
            Outcome::Success,
        ),
    ]);
}

#[test]
fn renders_verify_and_store_reports() {
    check_cases(vec![
        (
            Report::Verify(VerifyReport {
                verified_count: 1,
                failed_count: 1,
                packages: vec![
                    VerifyRow {
                        package: "ok".to_owned(),
                        tree_blake3: "aaa".to_owned(),
                        ok: true,
                        detail: "verified".to_owned(),
                    },
                    VerifyRow {
                        package: "bad".to_owned(),
                        tree_blake3: "bbb".to_owned(),
                        ok: false,
                        detail: "hash mismatch".to_owned(),
                    },
                ],
            }),
            Outcome::Error,
        ),
        (
            Report::StoreStatus(StoreStatusReport {
                store_dir: "/tmp/store".to_owned(),
                tree_count: 2,
                total_bytes: 100,
                live_root_count: 1,
                live_tree_count: 1,
                unreferenced_tree_count: 1,
                reclaimable_bytes: 50,
            }),
            Outcome::Success,
        ),
        (
            Report::StoreGc(StoreGcReport {
                dry_run: false,
                removed_trees: vec!["deadbeef".to_owned()],
                reclaimed_bytes: 50,
                pruned_roots: 1,
                live_trees: 1,
            }),
            Outcome::Success,
        ),
    ]);
}
