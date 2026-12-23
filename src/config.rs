use std::{
    ffi::OsString,
    fs, io,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::{Context, bail};
use serde::Deserialize;
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree, WIN32_ERROR},
        Security::{
            ACL,
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, ProgressInvokeNever, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW, TreeResetNamedSecurityInfoW},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            UNPROTECTED_DACL_SECURITY_INFORMATION,
        },
        System::Environment::ExpandEnvironmentStringsW,
    },
    core::{BOOL, HSTRING},
};

const ADMIN_ONLY_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const ADMIN_OWNER_SDDL: &str = "O:BA";
const USERS_READ_SDDL: &str = "D:AI(A;OICI;FR;;;AU)";
const CONFIG_FILE: &str = "config.toml";
const MIB: u64 = 1024 * 1024;
const DAY_SECS: u64 = 86_400;

pub struct Config {
    pub data_dir: PathBuf,
    pub max_file_bytes: u64,
    pub file_timeout: Duration,
    pub rules_max_age: Duration,
    pub threads: usize,
    pub high_score: i64,
    pub medium_score: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileSettings {
    max_file_mb: u64,
    file_timeout_secs: u64,
    rules_max_age_days: u64,
    threads: usize,
    high_score: i64,
    medium_score: i64,
}

impl Default for FileSettings {
    fn default() -> Self {
        Self {
            max_file_mb: 100,
            file_timeout_secs: 10,
            rules_max_age_days: 7,
            threads: thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).max(1)),
            high_score: 80,
            medium_score: 60,
        }
    }
}

impl Config {
    pub fn open(data_dir: PathBuf) -> anyhow::Result<Config> {
        fs::create_dir_all(&data_dir).with_context(|| format!("cannot create {}", data_dir.display()))?;
        restrict_to_admins(&data_dir)?;
        let cfg = Config::from_dir(data_dir)?;
        cfg.create_dirs()?;
        share_reports(&cfg.reports_dir())?;
        Ok(cfg)
    }

    pub fn from_dir(data_dir: PathBuf) -> anyhow::Result<Config> {
        let path = data_dir.join(CONFIG_FILE);
        let settings: FileSettings = match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).with_context(|| format!("invalid {}", path.display()))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => FileSettings::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        if settings.threads == 0 {
            bail!("threads must be at least 1 in {}", path.display());
        }
        let max_file_bytes = settings.max_file_mb.checked_mul(MIB).with_context(|| format!("max_file_mb is too large in {}", path.display()))?;
        let rules_max_age = settings.rules_max_age_days.checked_mul(DAY_SECS).with_context(|| format!("rules_max_age_days is too large in {}", path.display()))?;
        Ok(Config {
            data_dir,
            max_file_bytes,
            file_timeout: Duration::from_secs(settings.file_timeout_secs),
            rules_max_age: Duration::from_secs(rules_max_age),
            threads: settings.threads,
            high_score: settings.high_score,
            medium_score: settings.medium_score,
        })
    }

    pub fn rules_dir(&self) -> PathBuf {
        self.data_dir.join("rules")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    pub fn create_dirs(&self) -> anyhow::Result<()> {
        for dir in [self.rules_dir(), self.reports_dir()] {
            fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        Ok(())
    }
}

pub fn data_dir() -> PathBuf {
    expand_path("%ProgramData%").join("Xngel")
}

pub fn expand_path(template: &str) -> PathBuf {
    let source = HSTRING::from(template);
    let needed = unsafe { ExpandEnvironmentStringsW(&source, None) };
    let mut buffer = vec![0u16; needed as usize];
    let written = unsafe { ExpandEnvironmentStringsW(&source, Some(&mut buffer)) } as usize;
    match written {
        0 => PathBuf::from(template),
        n => PathBuf::from(OsString::from_wide(&buffer[..n - 1])),
    }
}

fn restrict_to_admins(dir: &Path) -> anyhow::Result<()> {
    apply_dacl(dir, ADMIN_ONLY_SDDL)?;
    reset_tree(dir, ADMIN_OWNER_SDDL, OWNER_SECURITY_INFORMATION)
}

fn share_reports(dir: &Path) -> anyhow::Result<()> {
    with_descriptor(dir, USERS_READ_SDDL, |name, _, dacl| unsafe { SetNamedSecurityInfoW(name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, None, None, dacl, None) })
}

fn apply_dacl(dir: &Path, sddl: &str) -> anyhow::Result<()> {
    reset_tree(dir, sddl, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION)
}

fn reset_tree(dir: &Path, sddl: &str, info: OBJECT_SECURITY_INFORMATION) -> anyhow::Result<()> {
    with_descriptor(dir, sddl, |name, owner, dacl| unsafe { TreeResetNamedSecurityInfoW(name, SE_FILE_OBJECT, info, owner, None, dacl, None, false, None, ProgressInvokeNever, None) })
}

fn with_descriptor(dir: &Path, sddl: &str, apply: impl FnOnce(&HSTRING, Option<PSID>, Option<*const ACL>) -> WIN32_ERROR) -> anyhow::Result<()> {
    unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut descriptor, None)?;
        let (mut present, mut defaulted) = (BOOL::default(), BOOL::default());
        let (mut dacl, mut owner) = (std::ptr::null_mut::<ACL>(), PSID::default());
        let result = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            .and_then(|()| GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted))
            .map(|()| apply(&HSTRING::from(dir.as_os_str()), Some(owner), Some(dacl.cast_const())));
        LocalFree(Some(HLOCAL(descriptor.0)));
        result?.ok().with_context(|| format!("cannot set permissions on {}", dir.display()))
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, time::Duration};

    use tempfile::{TempDir, tempdir};
    use windows::{
        Win32::{
            Foundation::{HLOCAL, LocalFree},
            Security::{
                Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT},
                DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            },
        },
        core::{HSTRING, PWSTR},
    };

    use super::*;

    fn with_config(text: &str) -> (TempDir, anyhow::Result<Config>) {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("config.toml"), text).unwrap();
        let config = Config::from_dir(dir.path().into());
        (dir, config)
    }

    fn dacl_of(path: &Path) -> String {
        unsafe {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            GetNamedSecurityInfoW(&HSTRING::from(path.as_os_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, None, None, &mut descriptor).ok().unwrap();
            let mut text = PWSTR::null();
            ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, None).unwrap();
            let sddl = text.to_string().unwrap();
            LocalFree(Some(HLOCAL(text.0.cast())));
            LocalFree(Some(HLOCAL(descriptor.0)));
            sddl
        }
    }

    #[test]
    fn defaults_without_config_file() {
        let d = tempdir().unwrap();
        let c = Config::from_dir(d.path().into()).unwrap();
        assert_eq!(c.max_file_bytes, 100 * 1024 * 1024);
        assert_eq!(c.file_timeout, Duration::from_secs(10));
        assert_eq!(c.rules_max_age, Duration::from_secs(7 * 86_400));
        assert_eq!((c.high_score, c.medium_score), (80, 60));
        assert!(c.threads >= 1);
    }

    #[test]
    fn config_file_overrides() {
        let (_d, c) = with_config("max_file_mb = 20\nthreads = 2");
        let c = c.unwrap();
        assert_eq!((c.max_file_bytes, c.threads), (20 * 1024 * 1024, 2));
    }

    #[test]
    fn unknown_key_is_an_error() {
        assert!(with_config("max_file_megabytes = 5").1.is_err());
    }

    #[test]
    fn zero_threads_is_an_error() {
        assert!(with_config("threads = 0").1.is_err());
    }

    #[test]
    fn oversized_max_file_is_an_error() {
        assert!(with_config("max_file_mb = 18446744073709551615").1.is_err());
    }

    #[test]
    fn dirs_hang_off_data_dir() {
        let d = tempdir().unwrap();
        let c = Config::from_dir(d.path().into()).unwrap();
        assert_eq!(c.rules_dir(), d.path().join("rules"));
        assert_eq!(c.reports_dir(), d.path().join("reports"));
    }

    #[test]
    fn expand_path_reads_windows_variables() {
        assert_eq!(expand_path("%SystemRoot%\\Temp"), PathBuf::from(std::env::var("SystemRoot").unwrap()).join("Temp"));
    }

    #[test]
    fn admin_dacl_is_protected_and_inherited() {
        let d = tempdir().unwrap();
        let child = d.path().join("rules");
        fs::create_dir(&child).unwrap();
        apply_dacl(d.path(), ADMIN_ONLY_SDDL).unwrap();
        let (parent, inherited) = (dacl_of(d.path()), dacl_of(&child));
        apply_dacl(d.path(), "D:(A;OICI;FA;;;WD)").unwrap();
        assert_eq!(parent, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert_eq!(inherited, "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)");
    }

    #[test]
    fn apply_dacl_resets_protected_children() {
        let d = tempdir().unwrap();
        let child = d.path().join("rules");
        fs::create_dir(&child).unwrap();
        apply_dacl(&child, "D:P(A;OICI;FA;;;WD)").unwrap();
        apply_dacl(d.path(), ADMIN_ONLY_SDDL).unwrap();
        let got = dacl_of(&child);
        apply_dacl(d.path(), "D:(A;OICI;FA;;;WD)").unwrap();
        assert_eq!(got, "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)");
    }

    #[test]
    fn share_reports_lets_users_read() {
        let d = tempdir().unwrap();
        let reports = d.path().join("reports");
        fs::create_dir(&reports).unwrap();
        apply_dacl(d.path(), ADMIN_ONLY_SDDL).unwrap();
        share_reports(&reports).unwrap();
        let got = dacl_of(&reports);
        apply_dacl(d.path(), "D:(A;OICI;FA;;;WD)").unwrap();
        assert_eq!(got, "D:AI(A;OICI;FR;;;AU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)");
    }

    #[test]
    fn open_secures_dir_before_reading_config() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("config.toml"), "threads = 0").unwrap();
        assert!(Config::open(d.path().into()).is_err());
        let got = dacl_of(d.path());
        apply_dacl(d.path(), "D:(A;OICI;FA;;;WD)").unwrap();
        assert_eq!(got, ADMIN_ONLY_SDDL);
    }
}
