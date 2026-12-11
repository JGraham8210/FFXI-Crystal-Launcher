use crate::logging::LogRing;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_FILE_PREFETCH_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_PREFETCH_BYTES: u64 = 128 * 1024 * 1024;
const PREFETCH_COOLDOWN: Duration = Duration::from_secs(300);

static PREFETCH_HISTORY: OnceLock<Mutex<HashMap<PathBuf, Instant>>> = OnceLock::new();
static PREFETCH_CANCEL: AtomicBool = AtomicBool::new(false);

/// Request any active startup page-cache prefetch worker to stop immediately so it never
/// competes with FFXI's initial `.DAT` disk I/O during game launch.
pub fn cancel_startup_prefetch() {
    PREFETCH_CANCEL.store(true, Ordering::Release);
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchStats {
    pub files_touched: usize,
    pub bytes_read: u64,
}

/// Asynchronously warm the OS page cache with FFXI & PlayOnline startup hot files
/// (`polcore.dll`, `FFXi.dll`, `FFXiMain.dll`, `VTABLE*.DAT`, `FTABLE*.DAT`, `*.ani` cursors,
/// plus caller-resolved runtime binaries such as `pol.exe`, `Hook.dll`, `Ashita.dll`, and active
/// `d3d8.dll` proxy).
///
/// Pure read-only local disk I/O with zero network traffic, bounded to 128 MiB total,
/// deduplicated per installation folder for 5 minutes, run at below-normal priority on Windows,
/// and cancellable via [`cancel_startup_prefetch`].
pub fn spawn_startup_prefetch_with_extras(
    ffxi_dir: PathBuf,
    pol_dir: PathBuf,
    extra_files: Vec<PathBuf>,
    logs: LogRing,
) {
    if !ffxi_dir.is_dir() && !pol_dir.is_dir() && extra_files.iter().all(|p| !p.is_file()) {
        return;
    }

    let key = ffxi_dir
        .canonicalize()
        .unwrap_or_else(|_| ffxi_dir.clone());
    let now = Instant::now();
    let history = PREFETCH_HISTORY.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = history.lock() {
        if let Some(&last) = map.get(&key)
            && now.duration_since(last) < PREFETCH_COOLDOWN
        {
            return;
        }
        map.insert(key, now);
    }

    PREFETCH_CANCEL.store(false, Ordering::Release);
    std::thread::Builder::new()
        .name("crystal-prefetch".into())
        .spawn(move || {
            #[cfg(windows)]
            unsafe {
                use windows_sys::Win32::System::Threading::{
                    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
                };
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
            }
            let started = Instant::now();
            let stats = prefetch_startup_files_with_extras(&ffxi_dir, &pol_dir, &extra_files);
            if stats.files_touched > 0 {
                let mib = stats.bytes_read as f64 / (1024.0 * 1024.0);
                logs.info(
                    "prefetch",
                    format!(
                        "Warmed OS page cache: {} startup file(s) ({mib:.1} MiB in {} ms)",
                        stats.files_touched,
                        started.elapsed().as_millis()
                    ),
                );
            }
        })
        .ok();
}

/// Synchronously warm hot startup files under `ffxi_dir`, `pol_dir`, and `extra_files`
/// (`pol.exe`, `Hook.dll`, `Ashita.dll`, active `d3d8.dll` proxy) into the OS page cache.
pub fn prefetch_startup_files_with_extras(
    ffxi_dir: &Path,
    pol_dir: &Path,
    extra_files: &[PathBuf],
) -> PrefetchStats {
    prefetch_startup_files_cancellable(ffxi_dir, pol_dir, extra_files, &PREFETCH_CANCEL)
}

fn prefetch_startup_files_cancellable(
    ffxi_dir: &Path,
    pol_dir: &Path,
    extra_files: &[PathBuf],
    cancel: &AtomicBool,
) -> PrefetchStats {
    if cancel.load(Ordering::Acquire) {
        return PrefetchStats::default();
    }
    let mut targets: Vec<PathBuf> = Vec::with_capacity(48 + extra_files.len());
    let mut seen: HashSet<PathBuf> = HashSet::with_capacity(48 + extra_files.len());
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.canonicalize().unwrap_or_else(|_| p.clone());
            if seen.insert(key) {
                targets.push(p);
            }
        }
    };

    // 0. Host executable, hook DLLs (`Hook.dll` / `Ashita.dll`), and active `d3d8.dll` proxy
    for extra in extra_files {
        push_if_file(extra.clone());
    }

    // 1. PlayOnline core COM library
    let com_dir = pol_dir.join("viewer").join("com");
    for dll in ["polcore.dll", "polcoreEU.dll"] {
        push_if_file(com_dir.join(dll));
    }

    // 2. FFXI binaries + root VTABLE/FTABLE DAT indices
    for name in ["FFXi.dll", "FFXiMain.dll", "VTABLE.DAT", "FTABLE.DAT"] {
        push_if_file(ffxi_dir.join(name));
    }

    // 3. Expansion ROM2..ROM9 VTABLE/FTABLE index tables
    for n in 2..=9u8 {
        let rom_dir = ffxi_dir.join(format!("ROM{n}"));
        if rom_dir.is_dir() {
            for prefix in ["VTABLE", "FTABLE"] {
                push_if_file(rom_dir.join(format!("{prefix}{n}.DAT")));
            }
        }
    }

    // 4. Startup `.ani` animated cursor files in FFXI root
    if let Ok(entries) = std::fs::read_dir(ffxi_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ani"))
            {
                push_if_file(p);
            }
        }
    }

    let mut stats = PrefetchStats::default();
    let mut buf = vec![0u8; 256 * 1024];

    for path in targets {
        if cancel.load(Ordering::Acquire) || stats.bytes_read >= MAX_TOTAL_PREFETCH_BYTES {
            break;
        }
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        let mut file_read = 0u64;
        let remaining_total = MAX_TOTAL_PREFETCH_BYTES.saturating_sub(stats.bytes_read);
        let file_limit = MAX_FILE_PREFETCH_BYTES.min(remaining_total);

        while file_read < file_limit {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let want = ((file_limit - file_read) as usize).min(buf.len());
            match file.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    file_read = file_read.saturating_add(n as u64);
                    // Touch one byte per 4 KiB page so the compiler cannot optimize reads away.
                    for i in (0..n).step_by(4096) {
                        std::hint::black_box(buf[i]);
                    }
                }
                Err(_) => break,
            }
        }

        if file_read > 0 {
            stats.files_touched += 1;
            stats.bytes_read = stats.bytes_read.saturating_add(file_read);
        }
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetches_hot_startup_files_and_skips_missing_paths() {
        let root = std::env::temp_dir().join(format!(
            "crystal-prefetch-test-{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ffxi = root.join("FFXI");
        let pol = root.join("POL");
        std::fs::create_dir_all(ffxi.join("ROM2")).unwrap();
        std::fs::create_dir_all(pol.join("viewer/com")).unwrap();

        std::fs::write(pol.join("viewer/com/polcore.dll"), vec![0xAA; 4096]).unwrap();
        std::fs::write(ffxi.join("FFXi.dll"), vec![0xBB; 2048]).unwrap();
        std::fs::write(ffxi.join("FFXiMain.dll"), vec![0xCC; 8192]).unwrap();
        std::fs::write(ffxi.join("VTABLE.DAT"), vec![0x11; 1024]).unwrap();
        std::fs::write(ffxi.join("ROM2/FTABLE2.DAT"), vec![0x22; 512]).unwrap();
        std::fs::write(ffxi.join("cursor00.ani"), vec![0x33; 256]).unwrap();
        // Unrelated large file should not be touched
        std::fs::write(ffxi.join("ignore.bin"), vec![0xFF; 16384]).unwrap();

        let no_cancel = AtomicBool::new(false);
        let stats = prefetch_startup_files_cancellable(&ffxi, &pol, &[], &no_cancel);
        assert_eq!(stats.files_touched, 6);
        assert_eq!(stats.bytes_read, 4096 + 2048 + 8192 + 1024 + 512 + 256);

        // Also warms extra runtime binaries (`pol.exe`, `Hook.dll`, `Ashita.dll`, active `d3d8.dll`)
        // and deduplicates duplicate paths while skipping missing paths.
        let host_exe = root.join("pol.exe");
        let hook_dll = root.join("Hook.dll");
        let ashita_dll = root.join("Ashita.dll");
        let d3d8_dll = root.join("d3d8.dll");
        std::fs::write(&host_exe, vec![0x44; 1500]).unwrap();
        std::fs::write(&hook_dll, vec![0x55; 700]).unwrap();
        std::fs::write(&ashita_dll, vec![0x66; 900]).unwrap();
        std::fs::write(&d3d8_dll, vec![0x77; 1100]).unwrap();
        let extras = vec![
            host_exe.clone(),
            host_exe,
            hook_dll,
            ashita_dll,
            d3d8_dll,
            root.join("missing.dll"),
        ];
        let stats_with_extras =
            prefetch_startup_files_cancellable(&ffxi, &pol, &extras, &no_cancel);
        assert_eq!(stats_with_extras.files_touched, 10);
        assert_eq!(
            stats_with_extras.bytes_read,
            4096 + 2048 + 8192 + 1024 + 512 + 256 + 1500 + 700 + 900 + 1100
        );

        let cancelled = AtomicBool::new(true);
        let aborted = prefetch_startup_files_cancellable(&ffxi, &pol, &extras, &cancelled);
        assert_eq!(aborted, PrefetchStats::default());

        let empty = prefetch_startup_files_cancellable(
            &root.join("missing"),
            &root.join("missing-pol"),
            &[],
            &no_cancel,
        );
        assert_eq!(empty, PrefetchStats::default());

        let _ = std::fs::remove_dir_all(&root);
    }
}
