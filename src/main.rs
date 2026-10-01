//! `clarified`: see `cli` and docs/design.md "CLI".

mod cli;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    // Usage errors exit 2 (clap's default), before any output on stdout.
    let args = cli::args::Args::parse();
    ExitCode::from(cli::run(args))
}
