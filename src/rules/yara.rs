use std::{
    fs,
    io::{Cursor, Read},
    path::Path,
    time::Duration,
};

use anyhow::{Context, bail};
use jiff::{SignedDuration, Timestamp};
use reqwest::{blocking::Client, header::ACCEPT};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use yara_x::MetaValue;
use zip::ZipArchive;

use crate::{config::Config, findings::RuleRef};

pub const RELEASES_URL: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
pub const ASSET_NAME: &str = "yara-forge-rules-core.zip";
pub const RULES_ENTRY: &str = "packages/core/yara-rules-core.yar";
const MAX_PACKAGE_BYTES: u64 = 50 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
const RULES_FILE: &str = "core.bin";
const STATE_FILE: &str = "state.json";
const NOT_AVAILABLE: &str = "N/A";
const LICENSE_KEYS: [&str; 3] = ["license", "malpedia_license", "license_url"];
const CACHE_MASK_SEED: &[u8] = b"xngel rules cache";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum RulesStatus {
    Current { release: String },
    Stale { release: String, reason: String },
    Unavailable { reason: String },
}

impl RulesStatus {
    pub fn message(&self) -> String {
        match self {
            RulesStatus::Current { release } => t!("rules.current", release = release),
            RulesStatus::Stale { release, reason } => t!("rules.stale", release = release, reason = reason),
            RulesStatus::Unavailable { reason } => t!("rules.unavailable", reason = reason),
        }
        .into_owned()
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            RulesStatus::Current { .. } => 0,
            RulesStatus::Stale { .. } | RulesStatus::Unavailable { .. } => 2,
        }
    }
}

pub struct LoadedRules {
    pub rules: Option<yara_x::Rules>,
    pub status: RulesStatus,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CacheState {
    pub release: String,
    pub sha256: String,
    pub fetched_at: Timestamp,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

pub fn ensure(cfg: &Config, force: bool) -> LoadedRules {
    let dir = cfg.rules_dir();
    match load_cached(&dir).ok() {
        Some((rules, state)) if !needs_download(Some(&state), Timestamp::now(), cfg.rules_max_age, force) => {
            LoadedRules { rules: Some(rules), status: RulesStatus::Current { release: state.release } }
        }
        cached => match download_and_install(&dir) {
            Ok((rules, release)) => LoadedRules { rules: Some(rules), status: RulesStatus::Current { release } },
            Err(e) => match cached {
                Some((rules, state)) => LoadedRules { rules: Some(rules), status: RulesStatus::Stale { release: state.release, reason: format!("{e:#}") } },
                None => LoadedRules { rules: None, status: RulesStatus::Unavailable { reason: format!("{e:#}") } },
            },
        },
    }
}

pub fn needs_download(cached: Option<&CacheState>, now: Timestamp, max_age: Duration, force: bool) -> bool {
    let max_age = SignedDuration::try_from(max_age).unwrap_or(SignedDuration::MAX);
    force || cached.is_none_or(|state| now.duration_since(state.fetched_at) >= max_age)
}

pub fn install(zip: &[u8], digest: &str, release: &str, dir: &Path) -> anyhow::Result<yara_x::Rules> {
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(zip)));
    if !digest.eq_ignore_ascii_case(&actual) {
        bail!("rules package digest mismatch: expected {digest}, got {actual}");
    }
    let mut source = String::new();
    ZipArchive::new(Cursor::new(zip))?
        .by_name(RULES_ENTRY)
        .with_context(|| format!("{RULES_ENTRY} missing in the rules package"))?
        .read_to_string(&mut source)?;
    let rules = compile(&source)?;
    let state = CacheState { release: release.to_owned(), sha256: actual, fetched_at: Timestamp::now() };
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut bytes = rules.serialize()?;
    mask(&mut bytes);
    write_atomic(&dir.join(RULES_FILE), &bytes)?;
    write_atomic(&dir.join(STATE_FILE), &serde_json::to_vec_pretty(&state)?)?;
    Ok(rules)
}

pub fn load_cached(dir: &Path) -> anyhow::Result<(yara_x::Rules, CacheState)> {
    let state: CacheState = serde_json::from_slice(&fs::read(dir.join(STATE_FILE))?)?;
    let mut bytes = fs::read(dir.join(RULES_FILE))?;
    mask(&mut bytes);
    let rules = yara_x::Rules::deserialize(bytes)?;
    Ok((rules, state))
}

pub fn compile(source: &str) -> anyhow::Result<yara_x::Rules> {
    Ok(yara_x::compile(source)?)
}

pub fn rule_ref(rule: &yara_x::Rule) -> RuleRef {
    let text = |key: &str| {
        rule.metadata().find_map(|(name, value)| match value {
            MetaValue::String(s) if name == key && !s.is_empty() && s != NOT_AVAILABLE => Some(s.to_owned()),
            _ => None,
        })
    };
    RuleRef {
        name: rule.identifier().to_owned(),
        description: text("description"),
        author: text("author").unwrap_or_else(|| "unknown".to_owned()),
        license: LICENSE_KEYS.into_iter().find_map(|key| text(key)),
        source: text("source_url"),
        score: rule.metadata().find_map(|(name, value)| match value {
            MetaValue::Integer(n) if name == "score" => Some(n),
            _ => None,
        }),
    }
}

fn download_and_install(dir: &Path) -> anyhow::Result<(yara_x::Rules, String)> {
    let client = Client::builder().user_agent(concat!("xngel/", env!("CARGO_PKG_VERSION"))).timeout(HTTP_TIMEOUT).build()?;
    let release: Release = client.get(RELEASES_URL).header(ACCEPT, "application/vnd.github+json").send()?.error_for_status()?.json()?;
    let tag = release.tag_name;
    let asset = release.assets.into_iter().find(|a| a.name == ASSET_NAME).with_context(|| format!("{ASSET_NAME} missing in release {tag}"))?;
    let digest = asset.digest.with_context(|| format!("{ASSET_NAME} has no digest in release {tag}"))?;
    if asset.size > MAX_PACKAGE_BYTES {
        bail!("{ASSET_NAME} is {} bytes, over the {MAX_PACKAGE_BYTES} byte limit", asset.size);
    }
    let response = client.get(&asset.browser_download_url).send()?.error_for_status()?;
    if response.content_length().is_some_and(|n| n > MAX_PACKAGE_BYTES) {
        bail!("{ASSET_NAME} download is over the {MAX_PACKAGE_BYTES} byte limit");
    }
    let bytes = response.bytes()?;
    if bytes.len() as u64 > MAX_PACKAGE_BYTES {
        bail!("{ASSET_NAME} download is over the {MAX_PACKAGE_BYTES} byte limit");
    }
    Ok((install(&bytes, &digest, &tag, dir)?, tag))
}

fn mask(bytes: &mut [u8]) {
    let key = Sha256::digest(CACHE_MASK_SEED);
    bytes.iter_mut().zip(key.iter().cycle()).for_each(|(byte, k)| *byte ^= k);
}

fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, bytes).with_context(|| format!("cannot write {}", temporary.display()))?;
    fs::rename(&temporary, path).with_context(|| format!("cannot replace {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{Cursor, Write},
        time::Duration,
    };

    use jiff::{SignedDuration, Timestamp};
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;

    const MARKER: &str = include_str!("../../tests/fixtures/marker.yar");
    const WEEK: Duration = Duration::from_secs(7 * 86_400);

    fn zip_with(entry: &str, text: &str) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file(entry, SimpleFileOptions::default()).unwrap();
        writer.write_all(text.as_bytes()).unwrap();
        writer.finish().unwrap().into_inner()
    }

    fn digest_of(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    fn fetched(at: Timestamp) -> CacheState {
        CacheState { release: "r".into(), sha256: String::new(), fetched_at: at }
    }

    fn first_match(source: &str) -> RuleRef {
        let rules = compile(source).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        let results = scanner.scan(b"..XNGEL-TEST-MARKER-7f3c..").unwrap();
        rule_ref(&results.matching_rules().next().unwrap())
    }

    #[test]
    fn install_compiles_and_caches() {
        let d = tempdir().unwrap();
        let zip = zip_with(RULES_ENTRY, MARKER);
        install(&zip, &digest_of(&zip), "r1", d.path()).unwrap();
        assert_eq!(load_cached(d.path()).unwrap().1.release, "r1");
    }

    #[test]
    fn digest_mismatch_keeps_previous_rules() {
        let d = tempdir().unwrap();
        let zip = zip_with(RULES_ENTRY, MARKER);
        install(&zip, &digest_of(&zip), "r1", d.path()).unwrap();
        let zip2 = zip_with(RULES_ENTRY, &MARKER.replace("7f3c", "0000"));
        assert!(install(&zip2, "sha256:00", "r2", d.path()).is_err());
        assert_eq!(load_cached(d.path()).unwrap().1.release, "r1");
    }

    #[test]
    fn corrupt_cache_is_treated_as_missing() {
        let d = tempdir().unwrap();
        let zip = zip_with(RULES_ENTRY, MARKER);
        install(&zip, &digest_of(&zip), "r1", d.path()).unwrap();
        fs::write(d.path().join("core.bin"), b"garbage").unwrap();
        assert!(load_cached(d.path()).is_err());
    }

    #[test]
    fn zip_without_entry_is_refused() {
        let d = tempdir().unwrap();
        let zip = zip_with("other.yar", MARKER);
        assert!(install(&zip, &digest_of(&zip), "r", d.path()).is_err());
    }

    #[test]
    fn needs_download_rules() {
        let now = Timestamp::now();
        let day = SignedDuration::from_hours(24);
        assert!(needs_download(None, now, WEEK, false));
        assert!(!needs_download(Some(&fetched(now - day)), now, WEEK, false));
        assert!(needs_download(Some(&fetched(now - day * 8)), now, WEEK, false));
        assert!(needs_download(Some(&fetched(now)), now, WEEK, true));
    }

    #[test]
    fn rule_ref_reads_forge_metadata() {
        let r = first_match(MARKER);
        assert_eq!((r.name.as_str(), r.author.as_str(), r.license.as_deref(), r.score), ("Xngel_Test_Marker", "Xngel tests", Some("CC0-1.0"), Some(85)));
        assert_eq!((r.description.as_deref(), r.source.as_deref()), (Some("Test marker"), Some("https://github.com/xynitra/xngel")));
    }

    #[test]
    fn rule_ref_falls_back_to_malpedia_license() {
        let source = MARKER.replace("license = \"CC0-1.0\"", "license_url = \"N/A\"\n        malpedia_license = \"CC BY-SA 4.0\"");
        assert_eq!(first_match(&source).license.as_deref(), Some("CC BY-SA 4.0"));
    }

    #[test]
    fn license_url_na_is_none() {
        let source = MARKER.replace("license = \"CC0-1.0\"", "license_url = \"N/A\"");
        assert_eq!(first_match(&source).license, None);
    }

    #[test]
    fn cache_file_hides_rule_patterns() {
        let d = tempdir().unwrap();
        let zip = zip_with(RULES_ENTRY, MARKER);
        install(&zip, &digest_of(&zip), "r1", d.path()).unwrap();
        let bytes = fs::read(d.path().join("core.bin")).unwrap();
        assert!(!bytes.windows(22).any(|w| w == b"XNGEL-TEST-MARKER-7f3c"));
        assert!(load_cached(d.path()).is_ok());
    }

    #[test]
    fn status_message_names_release() {
        assert!(RulesStatus::Current { release: "20261220".into() }.message().contains("20261220"));
        assert!(RulesStatus::Stale { release: "20261220".into(), reason: "offline".into() }.message().contains("offline"));
    }

    #[test]
    fn status_exit_codes() {
        assert_eq!(RulesStatus::Current { release: "r".into() }.exit_code(), 0);
        assert_eq!(RulesStatus::Stale { release: "r".into(), reason: "x".into() }.exit_code(), 2);
        assert_eq!(RulesStatus::Unavailable { reason: "x".into() }.exit_code(), 2);
    }
}
