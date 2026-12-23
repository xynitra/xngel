rust_i18n::i18n!("locales", fallback = "es");

pub mod cli;
pub mod commands;
pub mod config;
pub mod findings;
pub mod report;
pub mod rules;
pub mod scan;
pub mod system;

use clap::Parser;

use cli::{Cli, Command};
use config::{Config, restrict_to_admins};

pub fn run() -> u8 {
    rust_i18n::set_locale("es");
    match Cli::parse().command {
        Command::Scan(args) => prepare().map_or_else(report_error, |cfg| commands::scan(&args, &cfg)),
        Command::Rules => prepare().map_or_else(report_error, |cfg| commands::rules(&cfg)),
    }
}

fn prepare() -> anyhow::Result<Config> {
    let cfg = Config::load()?;
    cfg.create_dirs()?;
    restrict_to_admins(&cfg.data_dir)?;
    Ok(cfg)
}

fn report_error(error: anyhow::Error) -> u8 {
    eprintln!("{error:#}");
    2
}
