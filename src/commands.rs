use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

use indicatif::{ProgressBar, ProgressStyle};
use jiff::Timestamp;
use rust_i18n::t;
use windows::Win32::System::{
    RemoteDesktop::ProcessIdToSessionId,
    Threading::{BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetCurrentProcessId, SetPriorityClass},
};

use crate::{
    cli::ScanArgs,
    config::{Config, expand_path},
    findings::Finding,
    report::{FORMAT_VERSION, NotChecked, Report, ScanMode, html::render_html, save},
    rules::yara::{self, RulesStatus},
    scan::{
        files::{self, FileMatch, FileScan},
        targets::{ScanTargets, custom, fixed_drives, full, quick, target_spec},
    },
    system,
};

const USERS_ROOT: &str = r"%SystemDrive%\Users";
const SPINNER_TICK: Duration = Duration::from_millis(120);

pub fn rules(cfg: &Config) -> u8 {
    let status = yara::ensure(cfg, true).status;
    match status.exit_code() {
        0 => println!("{}", status.message()),
        _ => eprintln!("{}", status.message()),
    }
    status.exit_code()
}

pub fn scan(args: &ScanArgs, cfg: &Config) -> u8 {
    lower_priority();
    let started_at = Timestamp::now();
    let clock = Instant::now();
    let loaded = yara::ensure(cfg, false);
    if loaded.status.exit_code() != 0 {
        eprintln!("{}", loaded.status.message());
    }
    let (mode, targets) = scan_targets(args, cfg);
    let (file_scan, mut not_checked) = match &loaded.rules {
        Some(rules) => (scan_with_spinner(rules, &targets, cfg), Vec::new()),
        None => {
            let detail = match &loaded.status {
                RulesStatus::Unavailable { reason } => reason.clone(),
                _ => String::new(),
            };
            (FileScan { matches: Vec::new(), stats: Default::default() }, vec![NotChecked { area_key: "report.notChecked.yara".into(), detail }])
        }
    };
    not_checked.extend(missing_roots(&targets.roots));
    let report = Report {
        format_version: FORMAT_VERSION,
        app_version: env!("CARGO_PKG_VERSION").into(),
        machine: system::collect(),
        started_at,
        duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
        mode,
        roots: targets.roots.iter().map(|root| root.display().to_string()).collect(),
        rules: loaded.status,
        findings: findings_from(&file_scan.matches, cfg),
        stats: file_scan.stats,
        not_checked,
    }
    .sorted();
    let saved = match render_html(&report).and_then(|html| save(&report, &html, &cfg.reports_dir(), args.out.as_deref())) {
        Ok(saved) => saved,
        Err(error) => {
            eprintln!("{error:#}");
            return 2;
        }
    };
    println!("{}", t!("report.savedAt", path = saved.html.display()));
    println!("{}", t!("report.savedAt", path = saved.json.display()));
    if !args.no_open
        && has_desktop()
        && let Err(error) = Command::new("explorer.exe").arg(&saved.html).spawn()
    {
        eprintln!("cannot open {}: {error}", saved.html.display());
    }
    report.exit_code()
}

pub fn findings_from(matches: &[FileMatch], cfg: &Config) -> Vec<Finding> {
    matches.iter().flat_map(|m| m.rules.iter().map(|rule| Finding::from_yara(&m.path, &m.sha256, rule.clone(), cfg))).collect()
}

fn missing_roots(roots: &[PathBuf]) -> Vec<NotChecked> {
    roots.iter().filter(|root| !root.exists()).map(|root| NotChecked { area_key: "report.notChecked.missingPath".into(), detail: root.display().to_string() }).collect()
}

fn scan_targets(args: &ScanArgs, cfg: &Config) -> (ScanMode, ScanTargets) {
    let spec = target_spec();
    let expand = |template: &str| expand_path(template);
    if !args.paths.is_empty() {
        (ScanMode::Custom, custom(&spec, args.paths.clone(), &expand, &cfg.data_dir))
    } else if args.full {
        (ScanMode::Full, full(&spec, fixed_drives(), &expand, &cfg.data_dir))
    } else {
        (ScanMode::Quick, quick(&spec, &expand_path(USERS_ROOT), &expand, &cfg.data_dir))
    }
}

fn scan_with_spinner(rules: &yara_x::Rules, targets: &ScanTargets, cfg: &Config) -> FileScan {
    let spinner = ProgressBar::new_spinner();
    if let Ok(style) = ProgressStyle::with_template(&format!("{{spinner}} {}", t!("scan.progress", count = "{pos}"))) {
        spinner.set_style(style);
    }
    spinner.enable_steady_tick(SPINNER_TICK);
    let result = files::scan(rules, targets, cfg, &|count| spinner.set_position(count));
    spinner.finish_and_clear();
    result
}

fn lower_priority() {
    if let Err(error) = unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) } {
        eprintln!("cannot lower process priority: {error}");
    }
}

fn has_desktop() -> bool {
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.is_ok() && session != 0
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::findings::RuleRef;

    fn rule(name: &str) -> RuleRef {
        RuleRef { name: name.into(), description: None, author: "Xngel tests".into(), license: Some("CC0-1.0".into()), source: None, score: Some(85) }
    }

    #[test]
    fn findings_from_matches_one_per_rule() {
        let d = tempdir().unwrap();
        let cfg = Config::from_dir(d.path().to_path_buf()).unwrap();
        let matches = [FileMatch { path: PathBuf::from(r"C:\Users\Ana\Downloads\x.exe"), sha256: "ab".repeat(32), rules: vec![rule("RULE_A"), rule("RULE_B")] }];
        let f = findings_from(&matches, &cfg);
        assert_eq!(f.len(), 2);
        assert_ne!(f[0].id, f[1].id);
    }

    #[test]
    fn missing_roots_are_not_checked() {
        let d = tempdir().unwrap();
        let missing = d.path().join("missing");
        let got = missing_roots(&[d.path().to_path_buf(), missing.clone()]);
        assert_eq!(got, vec![NotChecked { area_key: "report.notChecked.missingPath".into(), detail: missing.display().to_string() }]);
        assert_ne!(t!("report.notChecked.missingPath"), "report.notChecked.missingPath");
    }
}