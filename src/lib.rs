rust_i18n::i18n!("locales", fallback = "es");

pub mod cli;
pub mod config;
pub mod findings;

use clap::Parser;

use cli::{Cli, Command};

pub fn run() -> u8 {
    rust_i18n::set_locale("es");
    match Cli::parse().command {
        Command::Scan(_) => 0,
        Command::Rules => 0,
    }
}
