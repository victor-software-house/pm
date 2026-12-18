//! Thin CLI entrypoint for `pm`.

mod cli;
mod commands;
mod completions;
mod context;
mod manifest_edit;
mod presentation;
mod workspace;

use ctl_core::catalog::skill::SkillProse;
use ctl_core::catalog::{CommandHints, CommandMeta, ErrorKindDoc};
use ctl_core::prelude::*;
use ctl_core::shell;
#[cfg(target_env = "musl")]
use mimalloc::MiMalloc;

use crate::cli::{Cli, Command};

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn skill_prose() -> SkillProse {
    SkillProse::new()
        .trigger(
            "Use when installing, locking, verifying, or projecting non-binary assets with pm.toml and pm.lock.",
        )
        .constraint(
            "Commit pm.lock beside pm.toml and run `pm sync --locked` in automated checks.",
        )
        .constraint(
            "Verify every packslip, OCI, and git dependency against an immutable digest before materializing roots.",
        )
        .workflow(
            "Run `pm add <source> --projection <preset>` to declare, lock, and materialize a package.",
        )
        .workflow(
            "Run `pm sync --locked --offline` to materialize verified roots from the local store with no network access.",
        )
        .workflow(
            "Run `pm env --shell nu` or `pm path --projection <name>` to wire active projection paths into a tool.",
        )
}

fn build_app() -> App<Cli> {
    let app = App::<Cli>::new("pm")
        .mounted_as("pm")
        .completion()
        .with_skill_prose(skill_prose())
        .view(|cli| match &cli.command {
            Command::Completion(_) | Command::Env(_) | Command::Path(_) => {
                shell::view(cli.output.format)
            }
            Command::Init(_)
            | Command::Lock
            | Command::Sync(_)
            | Command::Add(_)
            | Command::Remove(_)
            | Command::Outdated(_)
            | Command::Update(_)
            | Command::List
            | Command::Verify
            | Command::Store(_) => cli.output.view(),
        });
    register_command_meta(app)
}

fn register_command_meta(app: App<Cli>) -> App<Cli> {
    let usage = ErrorKindDoc::new("usage", 2, "Invalid CLI arguments or pm.toml manifest");
    let runtime = ErrorKindDoc::new("runtime", 1, "Verification, fetch, lock, or store failure");

    app.command_meta(
        CommandMeta::new(["init"])
            .hints(CommandHints::new().idempotent())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["lock"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["sync"])
            .hints(CommandHints::new().idempotent().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["add"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["remove"])
            .hints(CommandHints::new().destructive())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["outdated"])
            .hints(CommandHints::new().read_only().idempotent().open_world())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["update"])
            .hints(CommandHints::new().open_world())
            .error(usage.clone())
            .error(runtime.clone()),
    )
    .command_meta(
        CommandMeta::new(["env"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["path"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["list"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage.clone())
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["verify"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(usage)
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["store", "status"])
            .hints(CommandHints::new().read_only().idempotent())
            .error(runtime.clone())
            .as_resource(),
    )
    .command_meta(
        CommandMeta::new(["store", "gc"])
            .hints(CommandHints::new().destructive().idempotent())
            .error(runtime),
    )
}

fn main() -> ExitCode {
    build_app().run(commands::execute)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use ctl_core::parser;

    use super::build_app;
    use crate::cli::Cli;

    #[test]
    fn cli_debug_assert_and_catalog() {
        parser::verify::<Cli>();
        let _ = Cli::command();
        let catalog = build_app().catalog();
        assert_eq!(catalog.name, "pm", "catalog carries binary name");
        assert!(catalog.command(&["sync"]).is_some(), "sync in catalog");
        assert!(
            catalog.command(&["store", "gc"]).is_some(),
            "store gc in catalog"
        );
    }
}
