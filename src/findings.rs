use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::Config;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FindingKind {
    File,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuleRef {
    pub name: String,
    pub description: Option<String>,
    pub author: String,
    pub license: Option<String>,
    pub source: Option<String>,
    pub score: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub location: String,
    pub sha256: Option<String>,
    pub reason_key: String,
    pub action_key: String,
    pub rule: Option<RuleRef>,
}

impl Finding {
    pub fn from_yara(path: &Path, sha256: &str, rule: RuleRef, cfg: &Config) -> Finding {
        let location = path.display().to_string();
        Finding {
            id: finding_id(FindingKind::File, &location, Some(&rule.name)),
            kind: FindingKind::File,
            severity: severity_from_score(rule.score, cfg.high_score, cfg.medium_score),
            location,
            sha256: Some(sha256.to_owned()),
            reason_key: "findings.yaraReason".into(),
            action_key: "findings.yaraAction".into(),
            rule: Some(rule),
        }
    }
}

pub fn finding_id(kind: FindingKind, location: &str, rule: Option<&str>) -> String {
    let digest = Sha256::digest(format!("{kind:?}|{}|{}", location.to_lowercase(), rule.unwrap_or_default()));
    hex::encode(digest)[..16].to_owned()
}

pub fn severity_from_score(score: Option<i64>, high: i64, medium: i64) -> Severity {
    match score {
        None => Severity::Medium,
        Some(s) if s >= high => Severity::High,
        Some(s) if s >= medium => Severity::Medium,
        Some(_) => Severity::Low,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rust_i18n::t;
    use tempfile::tempdir;

    use super::*;

    fn rule(score: Option<i64>) -> RuleRef {
        RuleRef { name: "Xngel_Test_Marker".into(), description: Some("Test marker".into()), author: "Xngel tests".into(), license: Some("CC0-1.0".into()), source: None, score }
    }

    #[test]
    fn severity_orders_high_first() {
        assert!(Severity::High > Severity::Medium && Severity::Medium > Severity::Low && Severity::Low > Severity::Info);
    }

    #[test]
    fn severity_from_forge_score() {
        assert_eq!(severity_from_score(Some(80), 80, 60), Severity::High);
        assert_eq!(severity_from_score(Some(79), 80, 60), Severity::Medium);
        assert_eq!(severity_from_score(Some(60), 80, 60), Severity::Medium);
        assert_eq!(severity_from_score(Some(59), 80, 60), Severity::Low);
        assert_eq!(severity_from_score(None, 80, 60), Severity::Medium);
    }

    #[test]
    fn id_ignores_path_case() {
        assert_eq!(finding_id(FindingKind::File, "C:\\Users\\Ana\\x.exe", Some("R")), finding_id(FindingKind::File, "c:\\users\\ana\\X.EXE", Some("R")));
    }

    #[test]
    fn id_changes_with_rule() {
        assert_ne!(finding_id(FindingKind::File, "C:\\x", Some("A")), finding_id(FindingKind::File, "C:\\x", Some("B")));
    }

    #[test]
    fn id_is_16_hex_chars() {
        let id = finding_id(FindingKind::File, "C:\\x", None);
        assert!(id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn from_yara_uses_score_id_and_keys() {
        let d = tempdir().unwrap();
        let cfg = Config::from_dir(d.path().into()).unwrap();
        let path = Path::new("C:\\Users\\Ana\\Downloads\\a.exe");
        let f = Finding::from_yara(path, "ab12", rule(Some(85)), &cfg);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.id, finding_id(FindingKind::File, "C:\\Users\\Ana\\Downloads\\a.exe", Some("Xngel_Test_Marker")));
        assert_eq!((f.location.as_str(), f.sha256.as_deref()), ("C:\\Users\\Ana\\Downloads\\a.exe", Some("ab12")));
        assert_eq!((f.reason_key.as_str(), f.action_key.as_str()), ("findings.yaraReason", "findings.yaraAction"));
        assert_eq!(f.rule, Some(rule(Some(85))));
    }

    #[test]
    fn yara_keys_exist_in_locale() {
        rust_i18n::set_locale("es");
        assert_ne!(t!("findings.yaraReason"), "findings.yaraReason");
        assert_ne!(t!("findings.yaraAction"), "findings.yaraAction");
    }
}
