use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use rust_i18n::t;

#[derive(Parser)]
#[command(name = "xngel", about = t!("cli.about").to_string())]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    pub fn into_command(self) -> Command {
        self.command.unwrap_or_else(|| Command::Scan(ScanArgs::default()))
    }
}

#[derive(Subcommand)]
pub enum Command {
    #[command(about = t!("cli.scan").to_string())]
    Scan(ScanArgs),
    #[command(about = t!("cli.rules").to_string())]
    Rules,
}

#[derive(Args, Default)]
pub struct ScanArgs {
    #[arg(long, conflicts_with = "paths", help = t!("cli.full").to_string())]
    pub full: bool,
    #[arg(long = "path", value_name = "DIR", help = t!("cli.path").to_string())]
    pub paths: Vec<PathBuf>,
    #[arg(long, value_name = "DIR", help = t!("cli.out").to_string())]
    pub out: Option<PathBuf>,
    #[arg(long, help = t!("cli.noOpen").to_string())]
    pub no_open: bool,
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};
    use rust_i18n::t;

    use super::*;

    #[test]
    fn scan_defaults_to_quick() {
        let Command::Scan(a) = Cli::try_parse_from(["xngel", "scan"]).unwrap().into_command() else { panic!() };
        assert!(!a.full && a.paths.is_empty() && a.out.is_none() && !a.no_open);
    }

    #[test]
    fn no_command_runs_quick_scan() {
        let Command::Scan(a) = Cli::try_parse_from(["xngel"]).unwrap().into_command() else { panic!() };
        assert!(!a.full && a.paths.is_empty() && a.out.is_none() && !a.no_open);
    }

    #[test]
    fn press_enter_is_translated() {
        rust_i18n::set_locale("es");
        assert_ne!(t!("cli.pressEnter"), "cli.pressEnter");
    }

    #[test]
    fn path_repeats() {
        let Command::Scan(a) = Cli::try_parse_from(["xngel", "scan", "--path", "D:\\a", "--path", "E:\\"]).unwrap().into_command() else { panic!() };
        assert_eq!(a.paths.len(), 2);
    }

    #[test]
    fn full_conflicts_with_path() {
        assert!(Cli::try_parse_from(["xngel", "scan", "--full", "--path", "D:\\a"]).is_err());
    }

    #[test]
    fn help_comes_from_locale() {
        rust_i18n::set_locale("es");
        assert_ne!(t!("cli.about"), "cli.about");
        assert!(Cli::command().render_help().to_string().contains(&*t!("cli.about")));
    }
}
