//! Thin CLI entrypoint for `pm`.

mod cli;
mod commands;
mod context;
mod manifest_edit;
mod presentation;
mod workspace;

use ctl_core::prelude::*;
use ctl_core::shell;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    App::<Cli>::new("pm")
        .mounted_as("pm")
        .completion()
        .view(|cli| match &cli.command {
            Command::Completion(_) | Command::Env(_) | Command::Path(_) => {
                shell::view(cli.output.format)
            }
            Command::Lock
            | Command::Sync(_)
            | Command::Add(_)
            | Command::Remove(_)
            | Command::List
            | Command::Verify
            | Command::Store(_) => cli.output.view(),
        })
        .run(commands::execute)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use ctl_core::parser;

    use crate::cli::Cli;

    #[test]
    fn cli_debug_assert() {
        parser::verify::<Cli>();
        let _ = Cli::command();
    }
}
