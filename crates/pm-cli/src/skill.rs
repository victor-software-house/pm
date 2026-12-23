//! Progressive three-tier `SKILL.md` declaration for `pm`.

use ctl_core::prelude::*;

/// Builds the three-tier progressive skill document served by `pm skill`.
#[must_use]
pub(crate) fn doc() -> SkillDoc {
    SkillDoc::new()
        .description(const {
            SkillDescription::from_static(
                "Install, lock, verify, and project signed non-binary asset packs from pm.toml and pm.lock. Use when managing Nushell libraries, kiban rule packs, agent skills, or static assets.",
            )
        })
        .license("MIT")
        .compatibility("Requires `pm` on PATH.")
        .allowed_tool("Bash(pm:*)")
        .section(
            "Rules",
            doc! {
                ul {
                    li {
                        "Commit " code { "pm.lock" } " beside " code { "pm.toml" }
                        " and run " code { "pm sync --locked" } " in automated checks."
                    }
                    li {
                        "Pass " code { "--offline" } " with " code { "--locked" }
                        " to materialize verified roots from the local store with no network access."
                    }
                    li {
                        "Verify every packslip, OCI, and git dependency against an immutable digest before materializing roots."
                    }
                    li {
                        "Pass " code { "pm --global" } " (" code { "-g" }
                        ") to operate on the user profile in "
                        code { "$XDG_CONFIG_HOME/pm/" } "."
                    }
                }
            },
        )
        .commands_slot()
        .example(
            "Add, lock, and materialize a package into a projection",
            "pm add <source> --projection <preset>",
        )
        .example(
            "Sync verified roots offline in CI",
            "pm sync --locked --offline",
        )
        .example(
            "Export projection environment variables for Nushell",
            "pm env --shell nu",
        )
        .example(
            "Print a mounted pack path or projection directory",
            "pm path --projection <name>",
        )
        .topic(projections_topic())
        .topic(store_topic())
}

fn projections_topic() -> SkillTopic {
    SkillTopic::new(
        const { TopicSlug::from_static("projections") },
        "Built-in presets (nu, kiban, skills, assets) and environment variables",
        doc! {
            table(code) {
                head { "Preset", "Directory", "Environment variable" }
                row { "nu", "nu", "NU_LIB_DIRS" }
                row { "kiban", "kiban", "KIBAN_PACKS_DIR" }
                row { "skills", "skills", "PM_SKILLS_DIR" }
                row { "assets", "assets", "PM_ASSETS_DIR" }
            }
            p {
                "Use " code { "pm env --shell sh|nu|json" }
                " to print exports for every active projection, or "
                code { "pm path --projection <name>" } " for a single directory."
            }
        },
    )
    .alias("presets")
    .keyword("env")
    .keyword("paths")
}

fn store_topic() -> SkillTopic {
    SkillTopic::new(
        const { TopicSlug::from_static("store") },
        "Local content-addressed store inspection, verification, and garbage collection",
        doc! {
            ul {
                li {
                    "Run " code { "pm verify" }
                    " to re-hash every materialized store tree against "
                    code { "pm.lock" } "."
                }
                li {
                    "Run " code { "pm store status" }
                    " to inspect store disk usage and active root counts."
                }
                li {
                    "Run " code { "pm store gc --dry-run" } " before "
                    code { "pm store gc" }
                    " to prune unused store trees and dead root links."
                }
            }
        },
    )
    .alias("gc")
    .keyword("verify")
    .keyword("cache")
}
