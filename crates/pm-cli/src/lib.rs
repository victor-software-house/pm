//! Library entrypoint and configured [`ctl_core::App`] for `pm`.

pub mod cli;
mod commands;
mod completions;
mod context;
mod manifest_edit;
mod presentation;
mod skill;
mod workspace;

use ctl_core::prelude::*;
use ctl_core::shell;

use crate::cli::{Cli, Command};

/// Builds the configured [`App`] for `pm`.
#[must_use]
pub fn build_app() -> App<Cli> {
    App::<Cli>::new("pm")
        .mounted_as("pm")
        .completion()
        .command_metas(skill::command_meta())
        .skill(skill::doc())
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
        })
}

/// Runs `pm` against process arguments.
pub fn run() -> ExitCode {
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
        build_app()
            .verify_skill()
            .expect("pm SkillDoc passes contract");
    }
}
