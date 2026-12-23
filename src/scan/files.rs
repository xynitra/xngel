use std::{
    fs,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Instant,
};

use crossbeam_channel::{Receiver, Sender, bounded};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::{WalkDir, os::windows::MetadataExt};
use yara_x::{ScanError, Scanner};

use crate::{config::Config, findings::RuleRef, rules::yara::rule_ref, scan::targets::ScanTargets};

const QUEUE_DEPTH: usize = 1024;
const CLOUD_ATTRIBUTES: u32 = 0x1000 | 0x4_0000 | 0x40_0000;

pub struct FileMatch {
    pub path: PathBuf,
    pub sha256: String,
    pub rules: Vec<RuleRef>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanStats {
    pub scanned: u64,
    pub skipped_large: u64,
    pub cloud_only: u64,
    pub unreadable: u64,
    pub timed_out: u64,
    pub duration_ms: u64,
}

pub struct FileScan {
    pub matches: Vec<FileMatch>,
    pub stats: ScanStats,
}

#[derive(Default)]
struct Counters {
    scanned: AtomicU64,
    skipped_large: AtomicU64,
    cloud_only: AtomicU64,
    unreadable: AtomicU64,
    timed_out: AtomicU64,
}

pub fn scan(rules: &yara_x::Rules, targets: &ScanTargets, cfg: &Config, progress: &(dyn Fn(u64) + Sync)) -> FileScan {
    let started = Instant::now();
    let counters = Counters::default();
    let matches = Mutex::new(Vec::new());
    let (sender, receiver) = bounded(QUEUE_DEPTH);
    thread::scope(|scope| {
        for _ in 0..cfg.threads {
            let (receiver, counters, matches) = (receiver.clone(), &counters, &matches);
            scope.spawn(move || work(rules, cfg, receiver, counters, matches, progress));
        }
        drop(receiver);
        walk(targets, cfg, &sender, &counters);
        drop(sender);
    });
    let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
    FileScan {
        matches: matches.into_inner().unwrap_or_else(|e| e.into_inner()),
        stats: ScanStats {
            scanned: read(&counters.scanned),
            skipped_large: read(&counters.skipped_large),
            cloud_only: read(&counters.cloud_only),
            unreadable: read(&counters.unreadable),
            timed_out: read(&counters.timed_out),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        },
    }
}

pub fn is_cloud_placeholder(attributes: u32) -> bool {
    attributes & CLOUD_ATTRIBUTES != 0
}

fn walk(targets: &ScanTargets, cfg: &Config, sender: &Sender<PathBuf>, counters: &Counters) {
    for root in &targets.roots {
        let entries = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| !(e.file_type().is_dir() && targets.is_skipped(e.path(), e.depth())));
        for entry in entries {
            let Ok(entry) = entry else {
                counters.unreadable.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                counters.unreadable.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let skipped = if is_cloud_placeholder(metadata.file_attributes()) {
                Some(&counters.cloud_only)
            } else if metadata.len() > cfg.max_file_bytes {
                Some(&counters.skipped_large)
            } else {
                None
            };
            match skipped {
                Some(counter) => {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    if sender.send(entry.into_path()).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn work(rules: &yara_x::Rules, cfg: &Config, receiver: Receiver<PathBuf>, counters: &Counters, matches: &Mutex<Vec<FileMatch>>, progress: &(dyn Fn(u64) + Sync)) {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(cfg.file_timeout);
    for path in receiver {
        let Ok(data) = fs::read(&path) else {
            counters.unreadable.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        match scanner.scan(&data) {
            Ok(results) => {
                let found: Vec<RuleRef> = results.matching_rules().map(|rule| rule_ref(&rule)).collect();
                if !found.is_empty() {
                    let sha256 = hex::encode(Sha256::digest(&data));
                    matches.lock().unwrap_or_else(|e| e.into_inner()).push(FileMatch { path, sha256, rules: found });
                }
            }
            Err(ScanError::Timeout) => {
                counters.timed_out.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(_) => {
                counters.unreadable.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }
        progress(counters.scanned.fetch_add(1, Ordering::Relaxed) + 1);
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::windows::fs::OpenOptionsExt, path::Path, process::Command};

    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use windows::{
        Win32::Storage::FileSystem::{FILE_ATTRIBUTE_OFFLINE, SetFileAttributesW},
        core::HSTRING,
    };

    use super::*;
    use crate::{
        rules::yara::compile,
        scan::targets::{ScanTargets, custom, target_spec},
    };

    const MARKER: &[u8] = b"XNGEL-TEST-MARKER-7f3c";

    fn rules() -> yara_x::Rules {
        compile(include_str!("../../tests/fixtures/marker.yar")).unwrap()
    }

    fn config(dir: &Path) -> Config {
        Config::from_dir(dir.join("data")).unwrap()
    }

    fn targets(root: &Path) -> ScanTargets {
        ScanTargets { roots: vec![root.into()], skip_dir_names: target_spec().skip_dir_names, skip_paths: vec![] }
    }

    fn put(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn run(root: &Path, cfg: &Config) -> FileScan {
        scan(&rules(), &targets(root), cfg, &|_| {})
    }

    #[test]
    fn finds_marker_file() {
        let d = tempdir().unwrap();
        let root = d.path().join("root");
        put(&root.join("a.txt"), MARKER);
        put(&root.join("b.txt"), b"hello");
        let s = run(&root, &config(d.path()));
        assert_eq!(s.matches.len(), 1);
        assert!(s.matches[0].path.ends_with("a.txt"));
        assert_eq!(s.matches[0].sha256, hex::encode(Sha256::digest(MARKER)));
        assert_eq!(s.matches[0].rules[0].name, "Xngel_Test_Marker");
        assert_eq!(s.stats.scanned, 2);
    }

    #[test]
    fn skips_files_over_limit() {
        let d = tempdir().unwrap();
        let root = d.path().join("root");
        put(&root.join("big.txt"), MARKER);
        let mut cfg = config(d.path());
        cfg.max_file_bytes = 10;
        let s = run(&root, &cfg);
        assert!(s.matches.is_empty());
        assert_eq!(s.stats.skipped_large, 1);
    }

    #[test]
    fn skips_data_dir_and_av_folders() {
        let d = tempdir().unwrap();
        let program_data = d.path().join("ProgramData");
        put(&program_data.join("Xngel/rules/m.txt"), MARKER);
        put(&program_data.join("Microsoft/Windows Defender/Definition Updates/m.txt"), MARKER);
        put(&program_data.join("ok.txt"), b"hello");
        let expand = |s: &str| PathBuf::from(s.replace("%ProgramData%", program_data.to_str().unwrap()));
        let t = custom(&target_spec(), vec![program_data.clone()], &expand, &program_data.join("Xngel"));
        let s = scan(&rules(), &t, &config(d.path()), &|_| {});
        assert!(s.matches.is_empty());
        assert_eq!(s.stats.scanned, 1);
    }

    #[test]
    fn skips_cache_dir_names() {
        let d = tempdir().unwrap();
        let root = d.path().join("root");
        put(&root.join("x/Code Cache/f"), MARKER);
        assert!(run(&root, &config(d.path())).matches.is_empty());
    }

    #[test]
    fn explicit_root_named_like_cache_is_scanned() {
        let d = tempdir().unwrap();
        let root = d.path().join("Cache");
        put(&root.join("m.txt"), MARKER);
        assert_eq!(run(&root, &config(d.path())).matches.len(), 1);
    }

    #[test]
    fn offline_file_is_counted_cloud_only() {
        let d = tempdir().unwrap();
        let root = d.path().join("root");
        let file = root.join("cloud.txt");
        put(&file, MARKER);
        unsafe { SetFileAttributesW(&HSTRING::from(file.as_os_str()), FILE_ATTRIBUTE_OFFLINE) }.unwrap();
        let s = run(&root, &config(d.path()));
        assert_eq!((s.stats.cloud_only, s.stats.scanned, s.matches.len()), (1, 0, 0));
    }

    #[test]
    fn walk_does_not_follow_junctions() {
        let d = tempdir().unwrap();
        let a = d.path().join("a");
        put(&a.join("m.txt"), MARKER);
        let status = Command::new("cmd").arg("/c").arg("mklink").arg("/J").arg(a.join("loop")).arg(&a).output().unwrap().status;
        assert!(status.success());
        let s = run(&a, &config(d.path()));
        assert_eq!((s.stats.scanned, s.matches.len()), (1, 1));
    }

    #[test]
    fn cloud_placeholder_attributes_are_skipped() {
        assert!(is_cloud_placeholder(0x40_0000) && is_cloud_placeholder(0x4_0000) && is_cloud_placeholder(0x1000));
        assert!(!is_cloud_placeholder(0x20));
    }

    #[test]
    fn locked_file_is_counted_unreadable() {
        let d = tempdir().unwrap();
        let root = d.path().join("root");
        put(&root.join("locked.txt"), MARKER);
        let _lock = fs::OpenOptions::new().read(true).share_mode(0).open(root.join("locked.txt")).unwrap();
        let s = run(&root, &config(d.path()));
        assert_eq!((s.stats.unreadable, s.stats.scanned), (1, 0));
    }
}
