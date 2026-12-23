use askama::Template;
use jiff::tz::TimeZone;
use rust_i18n::t;

use super::{Report, ScanMode};
use crate::{
    findings::{Finding, Severity},
    system::{Antivirus, SmartAppControl},
};

const SEVERITY_ORDER: [Severity; 4] = [Severity::High, Severity::Medium, Severity::Low, Severity::Info];

#[derive(Template)]
#[template(path = "report.html")]
struct ReportPage<'a> {
    report: &'a Report,
}

struct SeverityGroup<'a> {
    class: &'static str,
    label: String,
    findings: Vec<&'a Finding>,
}

impl<'a> ReportPage<'a> {
    fn t(&self, key: &str) -> String {
        t!(key).into_owned()
    }

    fn lang(&self) -> String {
        rust_i18n::locale().to_string()
    }

    fn started(&self) -> String {
        self.report.started_at.to_zoned_datetime(TimeZone::system()).strftime("%Y-%m-%d %H:%M").to_string()
    }

    fn duration(&self) -> String {
        let seconds = self.report.duration_ms / 1000;
        t!("report.durationValue", minutes = seconds / 60, seconds = seconds % 60).into_owned()
    }

    fn windows(&self) -> String {
        let windows = &self.report.machine.windows;
        t!("report.windowsValue", product = windows.product, version = windows.display_version, build = windows.build).into_owned()
    }

    fn antivirus_state(&self, antivirus: &Antivirus) -> String {
        let enabled = if antivirus.enabled { "report.enabled" } else { "report.disabled" };
        let updated = if antivirus.up_to_date { "report.upToDate" } else { "report.outdated" };
        format!("{}, {}", self.t(enabled), self.t(updated))
    }

    fn antivirus_ok(&self, antivirus: &Antivirus) -> bool {
        antivirus.enabled && antivirus.up_to_date
    }

    fn smart_app_control(&self) -> String {
        self.t(match self.report.machine.smart_app_control {
            SmartAppControl::Off => "report.sac.off",
            SmartAppControl::On => "report.sac.on",
            SmartAppControl::Evaluation => "report.sac.evaluation",
            SmartAppControl::Unknown => "report.sac.unknown",
        })
    }

    fn smart_app_control_on(&self) -> bool {
        self.report.machine.smart_app_control == SmartAppControl::On
    }

    fn rules_ok(&self) -> bool {
        self.report.rules.exit_code() == 0
    }

    fn mode(&self) -> String {
        self.t(match self.report.mode {
            ScanMode::Quick => "report.modes.quick",
            ScanMode::Full => "report.modes.full",
            ScanMode::Custom => "report.modes.custom",
        })
    }

    fn generated(&self) -> String {
        t!("report.generated", version = self.report.app_version).into_owned()
    }

    fn groups(&self) -> Vec<SeverityGroup<'a>> {
        SEVERITY_ORDER
            .into_iter()
            .map(|severity| {
                let class = severity_class(severity);
                SeverityGroup { class, label: self.t(&format!("report.severity.{class}")), findings: self.report.findings.iter().filter(|f| f.severity == severity).collect() }
            })
            .filter(|group| !group.findings.is_empty())
            .collect()
    }

    fn https<'b>(&self, url: Option<&'b str>) -> Option<&'b str> {
        url.filter(|u| u.starts_with("https://"))
    }
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

pub fn render_html(report: &Report) -> anyhow::Result<String> {
    Ok(ReportPage { report }.render()?)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rust_i18n::t;

    use super::*;
    use crate::{
        findings::{Finding, FindingKind, RuleRef, Severity, finding_id},
        report::{NotChecked, tests::sample},
    };

    fn rule_finding(severity: Severity, rule: &str, license: Option<&str>, location: &str) -> Finding {
        Finding {
            id: finding_id(FindingKind::File, location, Some(rule)),
            kind: FindingKind::File,
            severity,
            location: location.into(),
            sha256: Some("ab".repeat(32)),
            reason_key: "findings.yaraReason".into(),
            action_key: "findings.yaraAction".into(),
            rule: Some(RuleRef { name: rule.into(), description: Some("Test marker".into()), author: "Xngel tests".into(), license: license.map(Into::into), source: Some("https://github.com/xynitra/xngel".into()), score: Some(85) }),
        }
    }

    fn full_sample() -> Report {
        Report {
            findings: vec![
                rule_finding(Severity::Low, "RULE_LOW", Some("CC0-1.0"), r"C:\Users\Ana\Downloads\low.exe"),
                rule_finding(Severity::High, "RULE_HIGH", Some("CC0-1.0"), r"C:\Users\Ana\Downloads\high.exe"),
                rule_finding(Severity::Medium, "RULE_MEDIUM", None, r"C:\Users\Ana\AppData\Roaming\medium.dll"),
                rule_finding(Severity::Info, "RULE_INFO", Some("DRL 1.1"), r"C:\ProgramData\info.ps1"),
            ],
            not_checked: vec![NotChecked { area_key: "report.notChecked.yara".into(), detail: "offline".into() }],
            ..sample()
        }
    }

    fn html() -> String {
        render_html(&full_sample()).unwrap()
    }

    #[test]
    fn html_shows_rule_author_and_license() {
        let h = html();
        assert!(h.contains("Xngel tests") && h.contains("CC0-1.0"));
    }

    #[test]
    fn html_escapes_file_names() {
        let mut report = full_sample();
        report.findings[0].location = r"C:\Users\Ana\Downloads\<script>alert(1)</script>.exe".into();
        let h = render_html(&report).unwrap();
        assert!(!h.contains("<script>alert(1)") && h.contains("&#60;script&#62;"));
    }

    #[test]
    fn html_groups_by_severity() {
        let h = html();
        assert!(h.find("RULE_HIGH").unwrap() < h.find("RULE_MEDIUM").unwrap());
        assert!(h.find("RULE_MEDIUM").unwrap() < h.find("RULE_LOW").unwrap());
        assert!(h.find("RULE_LOW").unwrap() < h.find("RULE_INFO").unwrap());
    }

    #[test]
    fn html_has_no_external_resources() {
        let h = html();
        assert!(!h.contains("<script") && !h.contains("<link") && !h.contains("src=\"http"));
    }

    #[test]
    fn html_lists_not_checked() {
        assert!(html().contains(&*t!("report.notChecked.yara")));
    }

    #[test]
    fn rule_without_license_shows_placeholder() {
        assert!(html().contains(&*t!("report.noLicense")));
    }

    #[test]
    fn nothing_found_needs_everything_checked() {
        let report = Report { findings: vec![], ..full_sample() };
        assert!(!render_html(&report).unwrap().contains(&*t!("report.noFindings")));
    }

    #[test]
    fn source_link_needs_https() {
        let mut report = full_sample();
        report.findings[0].rule.as_mut().unwrap().source = Some("javascript:alert(1)".into());
        assert!(!render_html(&report).unwrap().contains("javascript:"));
    }

    #[test]
    #[ignore]
    fn write_sample() {
        fs::write("target/sample-report.html", render_html(&full_sample()).unwrap()).unwrap();
    }
}