//! Semantic `ctl-core` presentation models for `pm` commands.

use std::collections::BTreeMap;

use ctl_core::{
    prelude::{Column, Document, Fields, Notice, NoticeLevel, Outcome, Present, Table},
    shell::Script,
};
use pm_sdk::{ListOutcome, OutdatedEntry, UpdateOutcome, VerifyOutcome};
use pm_store::{GcReport, StoreStatus};
use serde::{Serialize, Serializer, ser::SerializeStruct as _};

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

/// Output of `pm outdated`.
#[derive(Debug, Serialize)]
pub(crate) struct OutdatedReport {
    pub(crate) outdated_count: usize,
    pub(crate) check: bool,
    pub(crate) packages: Vec<OutdatedEntry>,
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
                row.status.as_str().to_owned(),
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

/// Output of `pm update`.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub(crate) struct UpdateReport(pub(crate) UpdateOutcome);

impl Present for UpdateReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("mode", if self.0.dry_run { "dry-run" } else { "apply" })
                .row("updated", self.0.updated_count.to_string()),
        );
        if !self.0.packages.is_empty() {
            let mut table = Table::new([
                Column::id("package"),
                Column::text("from"),
                Column::text("to"),
                Column::text("status"),
            ]);
            for row in &self.0.packages {
                table = table.row([
                    row.package.clone(),
                    row.from.clone(),
                    row.to.clone(),
                    row.status.as_str().to_owned(),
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

/// Output of `pm list`.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub(crate) struct ListReport(pub(crate) ListOutcome);

impl Present for ListReport {
    fn present(&self) -> Document {
        if self.0.packages.is_empty() {
            return Document::new().paragraph("No packages declared.");
        }
        let mut table = Table::new([
            Column::id("package"),
            Column::text("projection"),
            Column::text("mount"),
            Column::text("version"),
            Column::text("store"),
        ]);
        for row in &self.0.packages {
            table = table.row([
                row.package.clone(),
                row.projection.clone(),
                row.mount.clone(),
                row.version.clone(),
                row.store.as_str().to_owned(),
            ]);
        }
        Document::new().table(table)
    }
}

/// Output of `pm verify`.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub(crate) struct VerifyReport(pub(crate) VerifyOutcome);

impl Present for VerifyReport {
    fn present(&self) -> Document {
        let mut table = Table::new([
            Column::id("package"),
            Column::text("status"),
            Column::text("detail"),
        ]);
        for row in &self.0.packages {
            table = table.row([
                row.package.clone(),
                if row.ok { "ok" } else { "failed" }.to_owned(),
                row.detail.clone(),
            ]);
        }
        let mut doc = Document::new()
            .fields(
                Fields::new()
                    .row("verified", self.0.verified_count.to_string())
                    .row("failed", self.0.failed_count.to_string()),
            )
            .table(table);
        for row in self.0.packages.iter().filter(|item| !item.ok) {
            doc = doc.notice(Notice::new(
                NoticeLevel::Error,
                format!("package '{}': {}", row.package, row.detail),
            ));
        }
        doc
    }

    fn outcome(&self) -> Outcome {
        if self.0.failed_count == 0 { Outcome::Success } else { Outcome::Error }
    }
}

/// Output of `pm store status`.
#[derive(Debug)]
pub(crate) struct StoreStatusReport(pub(crate) StoreStatus);

impl Serialize for StoreStatusReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("StoreStatusReport", 7)?;
        state.serialize_field("store_dir", &self.0.store_dir.display().to_string())?;
        state.serialize_field("tree_count", &self.0.tree_count)?;
        state.serialize_field("total_bytes", &self.0.total_bytes)?;
        state.serialize_field("live_root_count", &self.0.live_root_count)?;
        state.serialize_field("live_tree_count", &self.0.live_tree_count)?;
        state.serialize_field("unreferenced_tree_count", &self.0.unreferenced_tree_count)?;
        state.serialize_field("reclaimable_bytes", &self.0.reclaimable_bytes)?;
        state.end()
    }
}

impl Present for StoreStatusReport {
    fn present(&self) -> Document {
        Document::new().fields(
            Fields::new()
                .row("store_dir", self.0.store_dir.display().to_string())
                .row("trees", self.0.tree_count.to_string())
                .row("total_bytes", self.0.total_bytes.to_string())
                .row("live_roots", self.0.live_root_count.to_string())
                .row("live_trees", self.0.live_tree_count.to_string())
                .row("unreferenced", self.0.unreferenced_tree_count.to_string())
                .row("reclaimable_bytes", self.0.reclaimable_bytes.to_string()),
        )
    }
}

/// Output of `pm store gc`.
#[derive(Debug)]
pub(crate) struct StoreGcReport {
    pub(crate) dry_run: bool,
    pub(crate) report: GcReport,
}

impl Serialize for StoreGcReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("StoreGcReport", 5)?;
        state.serialize_field("dry_run", &self.dry_run)?;
        state.serialize_field("removed_trees", &self.report.removed_trees)?;
        state.serialize_field("reclaimed_bytes", &self.report.reclaimed_bytes)?;
        state.serialize_field("pruned_roots", &self.report.pruned_roots)?;
        state.serialize_field("live_trees", &self.report.live_trees)?;
        state.end()
    }
}

impl Present for StoreGcReport {
    fn present(&self) -> Document {
        let mut doc = Document::new().fields(
            Fields::new()
                .row("mode", if self.dry_run { "dry-run" } else { "apply" })
                .row("removed_trees", self.report.removed_trees.len().to_string())
                .row("reclaimed_bytes", self.report.reclaimed_bytes.to_string())
                .row("pruned_roots", self.report.pruned_roots.to_string())
                .row("live_trees", self.report.live_trees.to_string()),
        );
        if !self.report.removed_trees.is_empty() {
            let mut table = Table::new([Column::id("tree_blake3")]);
            for hash in &self.report.removed_trees {
                table = table.row([hash.clone()]);
            }
            doc = doc.table(table);
        }
        doc
    }
}

#[cfg(test)]
mod tests;
