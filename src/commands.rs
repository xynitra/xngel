use rust_i18n::t;

use crate::{
    config::Config,
    rules::yara::{self, RulesStatus},
};

pub fn rules(cfg: &Config) -> u8 {
    let loaded = yara::ensure(cfg, true);
    match &loaded.status {
        RulesStatus::Current { release } => println!("{}", t!("rules.current", release = release)),
        RulesStatus::Stale { release, reason } => eprintln!("{}", t!("rules.stale", release = release, reason = reason)),
        RulesStatus::Unavailable { reason } => eprintln!("{}", t!("rules.unavailable", reason = reason)),
    }
    loaded.status.exit_code()
}
