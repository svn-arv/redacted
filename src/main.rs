//! redacted: local secret protection for AI coding assistants.
//! This file lists the modules and hands the exit code back to the OS.

// Reuse upstream decoy generators only in the binary's unit tests.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../vendor/redacted-core/src/fake_secrets.rs"]
mod fake_secrets;

mod cli;
mod config;
mod hook;
mod init;
mod integration;
mod opencode;
mod plugin;
mod pre_hook;
mod proxy;
mod settings;
mod stats;
mod stream;
mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
