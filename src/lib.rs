rust_i18n::i18n!("locales", fallback = "es");

pub mod cli;
pub mod commands;
pub mod config;
pub mod findings;
pub mod report;
pub mod rules;
pub mod scan;
pub mod system;

use std::io::{self, Write};

use clap::Parser;
use rust_i18n::t;
use windows::Win32::System::Console::{CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleProcessList, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode};

use cli::{Cli, Command};
use config::{Config, data_dir};

pub fn run() -> u8 {
    rust_i18n::set_locale("es");
    enable_virtual_terminal();
    let cli = Cli::parse();
    let pause = cli.command.is_none() && owns_console();
    let code = match cli.into_command() {
        Command::Scan(args) => Config::open(data_dir()).map_or_else(report_error, |cfg| commands::scan(&args, &cfg)),
        Command::Rules => Config::open(data_dir()).map_or_else(report_error, |cfg| commands::rules(&cfg)),
    };
    if pause {
        wait_for_enter();
    }
    code
}

fn enable_virtual_terminal() {
    for stream in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe {
            let Ok(handle) = GetStdHandle(stream) else { continue };
            let mut mode = CONSOLE_MODE::default();
            if GetConsoleMode(handle, &mut mode).is_ok() {
                let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

fn owns_console() -> bool {
    unsafe { GetConsoleProcessList(&mut [0u32; 2]) == 1 }
}

fn wait_for_enter() {
    print!("{} ", t!("cli.pressEnter"));
    let _ = io::stdout().flush();
    let _ = io::stdin().read_line(&mut String::new());
}

fn report_error(error: anyhow::Error) -> u8 {
    eprintln!("{error:#}");
    2
}
