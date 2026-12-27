//! Semantic `ctl-core` presentation models for `pm` commands.

use std::collections::BTreeMap;

use ctl_core::prelude::{Column, Document, Fields, Notice, NoticeLevel, Outcome, Present, Table};
use ctl_core::shell::Script;
use serde::Serialize;

use crate::cli::EnvShell;

/// Unified command report rendered by `ctl-core`.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum Report {
    Init(InitReport),
    Lock(LockReport),
    Sync(SyncReport),
    SyncCheck(SyncCheckReport),
    Outdated(OutdatedReport),
    Update(UpdateReport),
    Env(EnvReport),
    Path(PathReport),
    List(ListReport),
    Verify(VerifyReport),
    StoreStatus(StoreStatusReport),
    StoreGc(StoreGcReport),
    Script(Script),
}

impl Present for Report {
    fn present(&self) -> Document {
        match self {
            Self::Init(report) => report.present(),
            Self::Lock(report) => report.present(),
            Self::Sync(report) => report.present(),
            Self::SyncCheck(report) => report.present(),
            Self::Outdated(report) => report.present(),
            Self::Update(report) => report.present(),
            Self::Env(report) => report.present(),
            Self::Path(report) => report.present(),
            Self::List(report) => report.present(),
            Self::Verify(report) => report.present(),
            Self::StoreStatus(report) => report.present(),
            Self::StoreGc(report) => report.present(),
            Self::Script(script) => script.present(),
        }
    }

    fn outcome(&self) -> Outcome {
        match self {
            Self::SyncCheck(report) => report.outcome(),
            Self::Outdated(report) => report.outcome(),
            Self::Verify(report) => report.outcome(),
            Self::Init(_)
            | Self::Lock(_)
            | Self::Sync(_)
            | Self::Update(_)
            | Self::Env(_)
            | Self::Path(_)
            | Self::List(_)
            | Self::StoreStatus(_)
            | Self::StoreGc(_)
            | Self::Script(_) => Outcome::Success,
        }
    }
}

/// Output of `pm init`.
#[derive(Debug, Serialize)]
pub(crate) struct InitReport {
    pub(crate) manifest_path: String,
    pub(crate) layout: String,
    pub(crate) created: bool,
}

impl Present for InitReport {
    fn present(&self) -> Document {
        Document::new().fields(
            Fields::new()
                .row("manifest", self.manifest_path.clone())
                .row("layout", self.layout.clone())
                .row("created", self.created.to_string()),
        )
    }
}

/// Output of `pm sync --check`.
#[derive(Debug, Serialize)]
pub(crate) struct SyncCheckReport {
    pub(crate) ok: bool,
    pub(crate) root_dir: String,
    pub(crate) issues: Vec<String>,
}

impl Present for SyncCheckReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("status", if self.ok { "ok" } else { "drift" })
                .row("root", self.root_dir.clone())
                .row("issues", self.issues.len().to_string()),
        );
        for issue in &self.issues {
            doc = doc.notice(Notice::new(NoticeLevel::Error, issue.clone()));
        }
        doc
    }

    fn outcome(&self) -> Outcome {
        if self.ok { Outcome::Success } else { Outcome::Error }
    }
}

/// One row of `pm outdated`.
#[derive(Debug, Serialize)]
pub(crate) struct OutdatedRow {
    pub(crate) package: String,
    pub(crate) current: String,
    pub(crate) latest: String,
    pub(crate) status: String,
}

/// Output of `pm outdated`.
#[derive(Debug, Serialize)]
pub(crate) struct OutdatedReport {
    pub(crate) outdated_count: usize,
    pub(crate) check: bool,
    pub(crate) packages: Vec<OutdatedRow>,
}

impl Present for OutdatedReport {
    fn present(&self) -> Document {
        if self.packages.is_empty() {
            return Document::new().paragraph("No packages declared.");
        }
        let mut table = Table::new([
            Column::id("package"),
            Column::text("current"),
            Column::text("latest"),
            Column::text("status"),
        ]);
        for row in &self.packages {
            table = table.row([
                row.package.clone(),
                row.current.clone(),
                row.latest.clone(),
                row.status.clone(),
            ]);
        }
        Document::new()
            .fields(Fields::new().row("outdated", self.outdated_count.to_string()))
            .table(table)
    }

    fn outcome(&self) -> Outcome {
        if self.check && self.outdated_count > 0 {
            Outcome::Error
        } else {
            Outcome::Success
        }
    }
}

/// One row of `pm update`.
#[derive(Debug, Serialize)]
pub(crate) struct UpdateRow {
    pub(crate) package: String,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) status: String,
}

/// Output of `pm update`.
#[derive(Debug, Serialize)]
pub(crate) struct UpdateReport {
    pub(crate) dry_run: bool,
    pub(crate) updated_count: usize,
    pub(crate) packages: Vec<UpdateRow>,
}

impl Present for UpdateReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("mode", if self.dry_run { "dry-run" } else { "apply" })
                .row("updated", self.updated_count.to_string()),
        );
        if !self.packages.is_empty() {
            let mut table = Table::new([
                Column::id("package"),
                Column::text("from"),
                Column::text("to"),
                Column::text("status"),
            ]);
            for row in &self.packages {
                table = table.row([
                    row.package.clone(),
                    row.from.clone(),
                    row.to.clone(),
                    row.status.clone(),
                ]);
            }
            doc = doc.table(table);
        }
        doc
    }
}

/// Output of `pm lock`.
#[derive(Debug, Serialize)]
pub(crate) struct LockReport {
    pub(crate) lockfile_path: String,
    pub(crate) package_count: usize,
}

impl Present for LockReport {
    fn present(&self) -> Document {
        Document::new().fields(
            Fields::new()
                .row("lockfile", self.lockfile_path.clone())
                .row("packages", self.package_count.to_string()),
        )
    }
}

/// Output of `pm sync`, `pm add`, and `pm remove`.
#[derive(Debug, Serialize)]
pub(crate) struct SyncReport {
    pub(crate) root_dir: String,
    pub(crate) package_count: usize,
    pub(crate) link_count: usize,
    pub(crate) fetched_count: usize,
    pub(crate) env_vars: BTreeMap<String, String>,
}

impl Present for SyncReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("root", self.root_dir.clone())
                .row("packages", self.package_count.to_string())
                .row("links", self.link_count.to_string())
                .row("fetched", self.fetched_count.to_string()),
        );
        if !self.env_vars.is_empty() {
            let mut table = Table::new([Column::id("var"), Column::text("path")]);
            for (var, path) in &self.env_vars {
                table = table.row([var.clone(), path.clone()]);
            }
            doc = doc.table(table);
        }
        doc
    }
}

/// Output of `pm env`.
#[derive(Debug, Serialize)]
pub(crate) struct EnvReport {
    pub(crate) shell: EnvShell,
    pub(crate) root_dir: String,
    pub(crate) vars: BTreeMap<String, String>,
    pub(crate) text: String,
}

impl Present for EnvReport {
    fn present(&self) -> Document {
        Document::new().verbatim(self.text.clone())
    }
}

/// Output of `pm path`.
#[derive(Debug, Serialize)]
pub(crate) struct PathReport {
    pub(crate) path: String,
}

impl Present for PathReport {
    fn present(&self) -> Document {
        Document::new().verbatim(self.path.clone())
    }
}

/// One row of `pm list`.
#[derive(Debug, Serialize)]
pub(crate) struct ListRow {
    pub(crate) package: String,
    pub(crate) projection: String,
    pub(crate) mount: String,
    pub(crate) version: String,
    pub(crate) store: String,
    pub(crate) tree_blake3: String,
}

/// Output of `pm list`.
#[derive(Debug, Serialize)]
pub(crate) struct ListReport {
    pub(crate) locked: bool,
    pub(crate) packages: Vec<ListRow>,
}

impl Present for ListReport {
    fn present(&self) -> Document {
        if self.packages.is_empty() {
            return Document::new().paragraph("No packages declared.");
        }
        let mut table = Table::new([
            Column::id("package"),
            Column::text("projection"),
            Column::text("mount"),
            Column::text("version"),
            Column::text("store"),
        ]);
        for row in &self.packages {
            table = table.row([
                row.package.clone(),
                row.projection.clone(),
                row.mount.clone(),
                row.version.clone(),
                row.store.clone(),
            ]);
        }
        Document::new().table(table)
    }
}

/// One package verification outcome in `pm verify`.
#[derive(Debug, Serialize)]
pub(crate) struct VerifyRow {
    pub(crate) package: String,
    pub(crate) tree_blake3: String,
    pub(crate) ok: bool,
    pub(crate) detail: String,
}

/// Output of `pm verify`.
#[derive(Debug, Serialize)]
pub(crate) struct VerifyReport {
    pub(crate) verified_count: usize,
    pub(crate) failed_count: usize,
    pub(crate) packages: Vec<VerifyRow>,
}

impl Present for VerifyReport {
    fn present(&self) -> Document {
        let mut table = Table::new([
            Column::id("package"),
            Column::text("status"),
            Column::text("detail"),
        ]);
        for row in &self.packages {
            table = table.row([
                row.package.clone(),
                if row.ok { "ok" } else { "failed" }.to_owned(),
                row.detail.clone(),
            ]);
        }
        let mut doc = Document::new()
            .fields(
                Fields::new()
                    .row("verified", self.verified_count.to_string())
                    .row("failed", self.failed_count.to_string()),
            )
            .table(table);
        for row in self.packages.iter().filter(|item| !item.ok) {
            doc = doc.notice(Notice::new(
                NoticeLevel::Error,
                format!("package '{}': {}", row.package, row.detail),
            ));
        }
        doc
    }

    fn outcome(&self) -> Outcome {
        if self.failed_count == 0 { Outcome::Success } else { Outcome::Error }
    }
}

/// Output of `pm store status`.
#[derive(Debug, Serialize)]
pub(crate) struct StoreStatusReport {
    pub(crate) store_dir: String,
    pub(crate) tree_count: usize,
    pub(crate) total_bytes: u64,
    pub(crate) live_root_count: usize,
    pub(crate) live_tree_count: usize,
    pub(crate) unreferenced_tree_count: usize,
    pub(crate) reclaimable_bytes: u64,
}

impl Present for StoreStatusReport {
    fn present(&self) -> Document {
        Document::new().fields(
            Fields::new()
                .row("store_dir", self.store_dir.clone())
                .row("trees", self.tree_count.to_string())
                .row("total_bytes", self.total_bytes.to_string())
                .row("live_roots", self.live_root_count.to_string())
                .row("live_trees", self.live_tree_count.to_string())
                .row("unreferenced", self.unreferenced_tree_count.to_string())
                .row("reclaimable_bytes", self.reclaimable_bytes.to_string()),
        )
    }
}

/// Output of `pm store gc`.
#[derive(Debug, Serialize)]
pub(crate) struct StoreGcReport {
    pub(crate) dry_run: bool,
    pub(crate) removed_trees: Vec<String>,
    pub(crate) reclaimed_bytes: u64,
    pub(crate) pruned_roots: usize,
    pub(crate) live_trees: usize,
}

impl Present for StoreGcReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("mode", if self.dry_run { "dry-run" } else { "apply" })
                .row("removed_trees", self.removed_trees.len().to_string())
                .row("reclaimed_bytes", self.reclaimed_bytes.to_string())
                .row("pruned_roots", self.pruned_roots.to_string())
                .row("live_trees", self.live_trees.to_string()),
        );
        if !self.removed_trees.is_empty() {
            let mut table = Table::new([Column::id("tree_blake3")]);
            for hash in &self.removed_trees {
                table = table.row([hash.clone()]);
            }
            doc = doc.table(table);
        }
        doc
    }
}

#[cfg(test)]
mod tests;
