use crate::{config::Config, rules::yara};

pub fn rules(cfg: &Config) -> u8 {
    let status = yara::ensure(cfg, true).status;
    match status.exit_code() {
        0 => println!("{}", status.message()),
        _ => eprintln!("{}", status.message()),
    }
    status.exit_code()
}
