use std::{
    fs,
    path::{self, Component, Path, PathBuf, Prefix},
};

use serde::Deserialize;
use windows::{
    Win32::{
        Storage::FileSystem::{GetDriveTypeW, GetLogicalDriveStringsW},
        System::WindowsProgramming::DRIVE_FIXED,
    },
    core::HSTRING,
};

const SPEC_JSON: &str = include_str!("../../data/scan-targets.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetSpec {
    pub per_profile: Vec<String>,
    pub global: Vec<String>,
    pub skip_profiles: Vec<String>,
    pub skip_dir_names: Vec<String>,
    pub skip_paths: Vec<String>,
}

pub struct ScanTargets {
    pub roots: Vec<PathBuf>,
    pub skip_dir_names: Vec<String>,
    pub skip_paths: Vec<PathBuf>,
}

impl ScanTargets {
    pub fn is_skipped(&self, dir: &Path, depth: usize) -> bool {
        let named = dir.file_name().filter(|_| depth > 0).map(|n| n.to_string_lossy().to_lowercase());
        named.is_some_and(|n| self.skip_dir_names.iter().any(|s| s.to_lowercase() == n)) || {
            let dir = lower(dir);
            self.skip_paths.iter().any(|p| dir.starts_with(lower(p)))
        }
    }
}

pub fn target_spec() -> TargetSpec {
    serde_json::from_str(SPEC_JSON).expect("data/scan-targets.json is valid")
}

pub fn quick(spec: &TargetSpec, users_root: &Path, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets {
    let per_profile = profiles(users_root, &spec.skip_profiles).into_iter().flat_map(|profile| spec.per_profile.iter().flat_map(move |pattern| resolve(&profile, pattern)));
    let roots = per_profile.chain(spec.global.iter().map(|g| expand(g))).filter(|r| r.is_dir()).collect();
    finish(spec, roots, expand, data_dir)
}

pub fn full(spec: &TargetSpec, drives: Vec<PathBuf>, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets {
    finish(spec, drives, expand, data_dir)
}

pub fn custom(spec: &TargetSpec, paths: Vec<PathBuf>, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets {
    finish(spec, paths, expand, data_dir)
}

pub fn prune_nested(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut sorted = roots;
    sorted.sort_by_key(|r| r.components().count());
    sorted.into_iter().fold(Vec::new(), |mut kept: Vec<PathBuf>, root| {
        let low = lower(&root);
        if !kept.iter().any(|k| low.starts_with(lower(k))) {
            kept.push(root);
        }
        kept
    })
}

pub fn fixed_drives() -> Vec<PathBuf> {
    let needed = unsafe { GetLogicalDriveStringsW(None) } as usize;
    let mut buffer = vec![0u16; needed + 1];
    let written = unsafe { GetLogicalDriveStringsW(Some(&mut buffer)) } as usize;
    buffer[..written.min(buffer.len())]
        .split(|&c| c == 0)
        .filter(|d| !d.is_empty())
        .map(String::from_utf16_lossy)
        .filter(|d| unsafe { GetDriveTypeW(&HSTRING::from(d.as_str())) } == DRIVE_FIXED)
        .map(PathBuf::from)
        .collect()
}

fn finish(spec: &TargetSpec, roots: Vec<PathBuf>, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets {
    ScanTargets {
        roots: prune_nested(roots.iter().map(PathBuf::as_path).map(normalize).collect()),
        skip_dir_names: spec.skip_dir_names.clone(),
        skip_paths: spec.skip_paths.iter().map(|p| expand(p)).chain([data_dir.to_path_buf()]).collect(),
    }
}

fn normalize(root: &Path) -> PathBuf {
    let absolute = path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
    let mut parts = absolute.components();
    if let Some(Component::Prefix(prefix)) = parts.next()
        && let Prefix::VerbatimDisk(drive) = prefix.kind()
    {
        return PathBuf::from(format!("{}:", char::from(drive))).join(parts.as_path());
    }
    absolute
}

fn profiles(users_root: &Path, skip: &[String]) -> Vec<PathBuf> {
    fs::read_dir(users_root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()))
        .filter(|e| !skip.iter().any(|s| s.eq_ignore_ascii_case(&e.file_name().to_string_lossy())))
        .map(|e| e.path())
        .collect()
}

fn resolve(base: &Path, pattern: &str) -> Vec<PathBuf> {
    pattern.split('/').fold(vec![base.to_path_buf()], |paths, segment| match segment.strip_suffix('*') {
        Some(prefix) => paths.iter().flat_map(|p| children_with_prefix(p, prefix)).collect(),
        None => paths.into_iter().map(|p| p.join(segment)).collect(),
    })
}

fn children_with_prefix(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let prefix = prefix.to_lowercase();
    fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().to_lowercase().starts_with(&prefix)).map(|e| e.path()).collect()
}

fn lower(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn target_spec_parses() {
        let spec = target_spec();
        assert!(spec.per_profile.iter().any(|p| p == "Downloads") && spec.skip_dir_names.iter().any(|n| n == "Code Cache"));
    }

    #[test]
    fn quick_targets_cover_profiles() {
        let d = tempdir().unwrap();
        let users = d.path().join("Users");
        let ana = users.join("Ana");
        for dir in [ana.join("Downloads"), ana.join("AppData/Local/Temp"), ana.join("OneDrive - Personal/Escritorio"), users.join("Default/Downloads")] {
            fs::create_dir_all(dir).unwrap();
        }
        let expand = |s: &str| d.path().join("missing").join(s.replace('%', ""));
        let t = quick(&target_spec(), &users, &expand, &d.path().join("Xngel"));
        assert!(t.roots.contains(&ana.join("Downloads")) && t.roots.contains(&ana.join("OneDrive - Personal").join("Escritorio")));
        assert!(t.roots.contains(&ana.join("AppData").join("Local")) && !t.roots.contains(&ana.join("AppData/Local/Temp")));
        assert!(!t.roots.iter().any(|r| r.starts_with(users.join("Default"))));
    }

    #[test]
    fn roots_use_backslashes() {
        let d = tempdir().unwrap();
        let expand = |s: &str| PathBuf::from(s);
        let t = custom(&target_spec(), vec![PathBuf::from("C:/Windows/Temp")], &expand, d.path());
        assert_eq!(t.roots[0].to_str(), Some(r"C:\Windows\Temp"));
    }

    #[test]
    fn roots_are_absolute() {
        let d = tempdir().unwrap();
        let expand = |s: &str| PathBuf::from(s);
        let t = custom(&target_spec(), vec![PathBuf::from("rel"), PathBuf::from(r"\\?\C:\Windows\Temp")], &expand, d.path());
        assert!(t.roots.contains(&std::env::current_dir().unwrap().join("rel")));
        assert!(t.roots.contains(&PathBuf::from(r"C:\Windows\Temp")));
    }

    #[test]
    fn prune_nested_drops_children() {
        assert_eq!(prune_nested(vec!["C:\\a".into(), "c:\\A\\b".into(), "C:\\c".into()]), vec![PathBuf::from("C:\\a"), "C:\\c".into()]);
    }

    #[test]
    fn is_skipped_ignores_case() {
        let t = ScanTargets { roots: vec![], skip_dir_names: vec!["Code Cache".into()], skip_paths: vec!["C:\\ProgramData\\ESET".into()] };
        assert!(t.is_skipped(Path::new("C:\\x\\code cache"), 1) && t.is_skipped(Path::new("c:\\programdata\\eset\\updates"), 1));
        assert!(!t.is_skipped(Path::new("C:\\ProgramData\\ESETX"), 1) && !t.is_skipped(Path::new("C:\\x\\Code Cache"), 0));
    }
}
