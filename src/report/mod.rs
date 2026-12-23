pub mod html;

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::Context;
use jiff::{Timestamp, ZonedDateTime, tz::TimeZone};
use serde::{Deserialize, Serialize};

use crate::{
    findings::{Finding, Severity},
    rules::yara::RulesStatus,
    scan::files::ScanStats,
    system::MachineInfo,
};

pub const FORMAT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub format_version: u32,
    pub app_version: String,
    pub machine: MachineInfo,
    pub started_at: Timestamp,
    pub duration_ms: u64,
    pub mode: ScanMode,
    pub roots: Vec<String>,
    pub rules: RulesStatus,
    pub stats: ScanStats,
    pub findings: Vec<Finding>,
    pub not_checked: Vec<NotChecked>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ScanMode {
    Quick,
    Full,
    Custom,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NotChecked {
    pub area_key: String,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SavedReport {
    pub html: PathBuf,
    pub json: PathBuf,
}

impl Report {
    pub fn sorted(mut self) -> Report {
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.location.cmp(&b.location)));
        self
    }

    pub fn exit_code(&self) -> u8 {
        if !self.not_checked.is_empty() {
            2
        } else if self.findings.iter().any(|f| f.severity >= Severity::Medium) {
            1
        } else {
            0
        }
    }
}

pub fn file_stem(hostname: &str, started: &ZonedDateTime) -> String {
    format!("{hostname}-{}", started.strftime("%Y%m%d-%H%M%S"))
}

pub fn save(report: &Report, html: &str, dir: &Path, extra: Option<&Path>) -> anyhow::Result<SavedReport> {
    let stem = file_stem(&report.machine.hostname, &report.started_at.to_zoned_datetime(TimeZone::system()));
    let saved = SavedReport { html: dir.join(format!("{stem}.html")), json: dir.join(format!("{stem}.json")) };
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    fs::write(&saved.html, html).with_context(|| format!("cannot write {}", saved.html.display()))?;
    fs::write(&saved.json, serde_json::to_string_pretty(report)?).with_context(|| format!("cannot write {}", saved.json.display()))?;
    if let Some(extra) = extra {
        fs::create_dir_all(extra).with_context(|| format!("cannot create {}", extra.display()))?;
        for path in [&saved.html, &saved.json] {
            let target = extra.join(path.file_name().unwrap_or_default());
            fs::copy(path, &target).with_context(|| format!("cannot copy to {}", target.display()))?;
        }
    }
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use rust_i18n::t;
    use tempfile::tempdir;

    use super::*;
    use crate::{
        findings::{FindingKind, finding_id},
        system::{Antivirus, SmartAppControl, WindowsVersion},
    };

    fn finding(severity: Severity, location: &str) -> Finding {
        Finding { id: finding_id(FindingKind::File, location, None), kind: FindingKind::File, severity, location: location.into(), sha256: None, reason_key: "findings.yaraReason".into(), action_key: "findings.yaraAction".into(), rule: None }
    }

    pub(super) fn sample() -> Report {
        Report {
            format_version: FORMAT_VERSION,
            app_version: "0.1.0".into(),
            machine: MachineInfo {
                hostname: "PC-ANA".into(),
                windows: WindowsVersion { product: "Windows 11 Home".into(), display_version: "26H2".into(), build: "26300.10251".into() },
                antivirus: Some(vec![Antivirus { name: "Windows Defender".into(), enabled: true, up_to_date: true }]),
                smart_app_control: SmartAppControl::Off,
            },
            started_at: "2026-12-22T23:00:00Z".parse().unwrap(),
            duration_ms: 1234,
            mode: ScanMode::Quick,
            roots: vec![r"C:\Users\Ana\Downloads".into()],
            rules: RulesStatus::Current { release: "20261220".into() },
            stats: ScanStats { scanned: 10, ..Default::default() },
            findings: vec![finding(Severity::Medium, r"C:\b.exe")],
            not_checked: vec![],
        }
    }

    fn with(severities: &[Severity]) -> Report {
        Report { findings: severities.iter().enumerate().map(|(i, severity)| finding(*severity, &format!(r"C:\{i}.exe"))).collect(), ..sample() }
    }

    fn with_not_checked(severities: &[Severity]) -> Report {
        Report { not_checked: vec![NotChecked { area_key: "report.notChecked.yara".into(), detail: "offline".into() }], ..with(severities) }
    }

    #[test]
    fn json_round_trips_with_format_version() {
        let json = serde_json::to_string_pretty(&sample()).unwrap();
        assert!(json.contains("\"formatVersion\": 1"));
        assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), sample());
    }

    #[test]
    fn findings_sorted_by_severity() {
        let r = with(&[Severity::Low, Severity::High, Severity::Medium]);
        assert_eq!(r.sorted().findings.iter().map(|f| f.severity).collect::<Vec<_>>(), [Severity::High, Severity::Medium, Severity::Low]);
    }

    #[test]
    fn findings_with_same_severity_sorted_by_location() {
        let r = Report { findings: vec![finding(Severity::High, r"C:\b.exe"), finding(Severity::High, r"C:\a.exe")], ..sample() };
        assert_eq!(r.sorted().findings.iter().map(|f| f.location.as_str()).collect::<Vec<_>>(), [r"C:\a.exe", r"C:\b.exe"]);
    }

    #[test]
    fn exit_code_rules() {
        assert_eq!(with(&[]).exit_code(), 0);
        assert_eq!(with(&[Severity::Low]).exit_code(), 0);
        assert_eq!(with(&[Severity::Medium]).exit_code(), 1);
        assert_eq!(with_not_checked(&[Severity::High]).exit_code(), 2);
    }

    #[test]
    fn file_stem_keeps_four_digit_year() {
        let z: jiff::ZonedDateTime = "2100-01-02T03:04:05[America/Guayaquil]".parse().unwrap();
        assert_eq!(file_stem("PC-ANA", &z), "PC-ANA-21000102-030405");
    }

    #[test]
    fn save_writes_both_and_copies_to_extra() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("reports");
        let extra = tmp.path().join("copy");
        let s = save(&sample(), "<html></html>", &dir, Some(&extra)).unwrap();
        assert!(s.html.exists() && s.json.exists() && extra.join(s.json.file_name().unwrap()).exists() && extra.join(s.html.file_name().unwrap()).exists());
        assert_eq!(serde_json::from_str::<Report>(&fs::read_to_string(&s.json).unwrap()).unwrap(), sample());
    }

    #[test]
    fn not_checked_yara_key_exists() {
        assert_ne!(t!("report.notChecked.yara"), "report.notChecked.yara");
    }
}