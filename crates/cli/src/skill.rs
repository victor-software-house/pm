//! Skill doc and command metadata for `pm`.

use ctl_core::{
    catalog::{CommandHints, CommandMeta, ErrorKindDoc},
    prelude::*,
};

/// Builds the skill doc for `pm skill`.
pub(crate) fn doc() -> SkillDoc {
    skill! {
        description: "Install, lock, verify, and project signed non-binary asset packs from pm.toml and pm.lock. Use when managing Nushell libraries, kiban rule packs, agent skills, or static assets.",
        license: "MIT",
        compatibility: "Requires `pm` on PATH.",
        allowed_tools: ["Bash(pm:*)"],
        align_tables;

        section("Rules") {
            ul {
                li {
                    "Commit " code("pm.lock") " beside " code("pm.toml")
                    " and run " code("pm sync --locked") " in automated checks."
                }
                li {
                    "Pass " code("--offline") " with " code("--locked")
                    " to materialize verified roots from the local store with no network access."
                }
                li {
                    "Verify every packslip, OCI, and git dependency against an immutable digest before materializing roots."
                }
                li {
                    "Pass " code("pm --global") " (" code("-g")
                    ") to operate on the user profile in "
                    code("$XDG_CONFIG_HOME/pm/") "."
                }
            }
        }

        commands_slot;

        examples {
            "Add, lock, and materialize a package into a projection" => "pm add <source> --projection <preset>",
            "Sync verified roots offline in CI" => "pm sync --locked --offline",
            "Export projection environment variables for Nushell" => "pm env --shell nu",
            "Print a mounted pack path or projection directory" => "pm path --projection <name>",
        }

        topic("projections") {
            summary: "Built-in presets (nu, kiban, skills, assets) and environment variables",
            aliases: ["presets"],
            keywords: ["env", "paths"],

            table(code) {
                head { "Preset", "Directory", "Environment variable" }
                row { "nu", "nu", "NU_LIB_DIRS" }
                row { "kiban", "kiban", "KIBAN_PACKS_DIR" }
                row { "skills", "skills", "PM_SKILLS_DIR" }
                row { "assets", "assets", "PM_ASSETS_DIR" }
            }
            p {
                "Use " code("pm env --shell sh|nu|json")
                " to print exports for every active projection, or "
                code("pm path --projection <name>") " for a single directory."
            }
        }

        topic("store") {
            summary: "Local content-addressed store inspection, verification, and garbage collection",
            aliases: ["gc"],
            keywords: ["verify", "cache"],

            ul {
                li {
                    "Run " code("pm verify")
                    " to re-hash every materialized store tree against "
                    code("pm.lock") "."
                }
                li {
                    "Run " code("pm store status")
                    " to inspect store disk usage and active root counts."
                }
                li {
                    "Run " code("pm store gc --dry-run") " before "
                    code("pm store gc")
                    " to prune unused store trees and dead root links."
                }
            }
        }
    }
}

/// Returns per-command catalog metadata, safety hints, and error kinds for
/// `pm`.
pub(crate) fn command_meta() -> Vec<CommandMeta> {
    let usage = ErrorKindDoc::new(
        "pm.usage",
        2,
        "Invalid CLI arguments, manifest, or pin (also pm.manifest.* and pm.core.*)",
    );
    let runtime = ErrorKindDoc::new(
        "pm.runtime",
        1,
        "Verification, fetch, lock, or store failure (also pm.fetch.* and pm.store.*)",
    );

    vec![
        CommandMeta::new(["init"])
            .hints(CommandHints::new().idempotent())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["lock"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["sync"])
            .hints(CommandHints::new().idempotent().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["add"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["remove"])
            .hints(CommandHints::new().destructive())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["outdated"])
            .hints(CommandHints::new().read_only().idempotent().open_world())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["update"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
        CommandMeta::new(["env"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["path"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["list"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["verify"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage)
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["store", "status"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(runtime.clone())
            .as_resource(),
        CommandMeta::new(["store", "gc"])
            .hints(CommandHints::new().destructive().idempotent())
            .error(runtime),
    ]
}
