//! Build script for `crystal-app`:
//! - Embeds bundled UI assets (`assets/`) so `Crystal-Launcher.exe` runs cleanly standalone
//!   (including after in-place self-updates from Crystal Launcher 1.2.9).
//! - Embeds the 32-bit `pol.exe` game host when `CRYSTAL_HOST_EXE` is provided (or auto-discovered
//!   in release builds) so Windows releases ship as a single self-contained executable.
//! - Embeds `assets/crystal.ico` on Windows when `rc.exe` or `llvm-rc` is available.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    generate_embedded_assets(&manifest_dir.join("../../assets"), &out_dir);
    stage_embedded_host(&manifest_dir, &out_dir);
    compile_linux_glibc_math_compat(&out_dir);

    let ico = manifest_dir.join("../../assets/crystal.ico");
    println!("cargo:rerun-if-changed={}", ico.display());

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let rc_file = out_dir.join("crystal.rc");
    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.3.0".into());
    let (v_maj, v_min, v_pat) = parse_semver_triplet(&pkg_ver);
    let ver_quad = format!("{v_maj}.{v_min}.{v_pat}.0");
    let mut rc_contents = String::new();
    if ico.exists() {
        let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
        rc_contents.push_str(&format!("1 ICON \"{ico_escaped}\"\n\n"));
    }
    rc_contents.push_str(&format!(
        "1 VERSIONINFO\n\
FILEVERSION {v_maj},{v_min},{v_pat},0\n\
PRODUCTVERSION {v_maj},{v_min},{v_pat},0\n\
FILEFLAGSMASK 0x3fL\n\
FILEFLAGS 0x0L\n\
FILEOS 0x40004L\n\
FILETYPE 0x1L\n\
FILESUBTYPE 0x0L\n\
BEGIN\n\
    BLOCK \"StringFileInfo\"\n\
    BEGIN\n\
        BLOCK \"040904b0\"\n\
        BEGIN\n\
            VALUE \"CompanyName\", \"Crystal Launcher\\0\"\n\
            VALUE \"FileDescription\", \"Crystal Launcher\\0\"\n\
            VALUE \"FileVersion\", \"{ver_quad}\\0\"\n\
            VALUE \"InternalName\", \"Crystal-Launcher.exe\\0\"\n\
            VALUE \"OriginalFilename\", \"Crystal-Launcher.exe\\0\"\n\
            VALUE \"ProductName\", \"Crystal Launcher\\0\"\n\
            VALUE \"ProductVersion\", \"{ver_quad}\\0\"\n\
        END\n\
    END\n\
    BLOCK \"VarFileInfo\"\n\
    BEGIN\n\
        VALUE \"Translation\", 0x409, 1200\n\
    END\n\
END\n"
    ));
    let _ = fs::write(&rc_file, rc_contents);

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_env == "gnu" {
        let res_obj = out_dir.join("crystal_res.o");
        let (prefixed_windres, windres_target) = if target_arch == "x86" {
            ("i686-w64-mingw32-windres", "pe-i386")
        } else {
            ("x86_64-w64-mingw32-windres", "pe-x86-64")
        };
        let compiled = run_windres(prefixed_windres, windres_target, &rc_file, &res_obj)
            || run_windres("windres", windres_target, &rc_file, &res_obj);
        if compiled && res_obj.exists() {
            println!("cargo:rustc-link-arg-bin=Crystal-Launcher={}", res_obj.display());
        }
    } else {
        let res_file = out_dir.join("crystal.res");
        let compiled = run_rc("rc.exe", &res_file, &rc_file)
            || find_windows_sdk_rc().is_some_and(|rc| run_rc(&rc, &res_file, &rc_file))
            || Command::new("llvm-rc")
                .args(["/fo"])
                .arg(&res_file)
                .arg(&rc_file)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

        if compiled && res_file.exists() {
            println!("cargo:rustc-link-arg-bin=Crystal-Launcher={}", res_file.display());
        }
    }
}

fn generate_embedded_assets(assets_root: &Path, out_dir: &Path) {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    if assets_root.is_dir() {
        collect_asset_files(assets_root, assets_root, &mut entries);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let out_path = out_dir.join("embedded_assets.rs");
    let mut file = fs::File::create(&out_path).expect("create embedded_assets.rs");
    writeln!(file, "pub const ALL_PATHS: &[&str] = &[").unwrap();
    for (rel, _) in &entries {
        writeln!(file, "    {rel:?},").unwrap();
    }
    writeln!(file, "];").unwrap();
    writeln!(file, "pub fn get(path: &str) -> Option<&'static [u8]> {{").unwrap();
    writeln!(file, "    match path {{").unwrap();
    for (rel, abs) in &entries {
        let abs_str = abs.to_string_lossy();
        writeln!(file, "        {rel:?} => Some(include_bytes!({abs_str:?})),").unwrap();
    }
    writeln!(file, "        _ => None,").unwrap();
    writeln!(file, "    }}").unwrap();
    writeln!(file, "}}").unwrap();
}

fn collect_asset_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_asset_files(root, &path, out);
        } else if path.is_file() {
            if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("py")) {
                continue;
            }
            println!("cargo:rerun-if-changed={}", path.display());
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                let canonical = fs::canonicalize(&path).unwrap_or(path);
                out.push((rel_str, canonical));
            }
        }
    }
}

fn resolve_target_dir(manifest_dir: &Path, out_dir: &Path) -> PathBuf {
    if let Some(explicit) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(explicit);
    }
    // `OUT_DIR` is `<target_dir>/[<triple>/]<profile>/build/<pkg-hash>/out`.
    for anc in out_dir.ancestors() {
        if anc.file_name().and_then(|n| n.to_str()) == Some("build")
            && let Some(profile_dir) = anc.parent()
            && let Some(parent) = profile_dir.parent()
        {
            if parent.join("CACHEDIR.TAG").is_file() || parent.join(".rustc_info.json").is_file() {
                return parent.to_path_buf();
            }
            if let Some(grand) = parent.parent()
                && (grand.join("CACHEDIR.TAG").is_file()
                    || grand.join(".rustc_info.json").is_file())
            {
                return grand.to_path_buf();
            }
            return parent.to_path_buf();
        }
    }
    manifest_dir.join("../../target")
}

fn stage_embedded_host(manifest_dir: &Path, out_dir: &Path) {
    println!("cargo:rerun-if-env-changed=CRYSTAL_HOST_EXE");
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_DIR");
    let dest = out_dir.join("embedded_pol.exe");

    let explicit_env = std::env::var_os("CRYSTAL_HOST_EXE").map(PathBuf::from);
    if let Some(ref p) = explicit_env {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    let explicit = explicit_env.filter(|p| p.is_file());

    let target_dir = resolve_target_dir(manifest_dir, out_dir);
    let candidates = [
        target_dir.join("i686-pc-windows-msvc/release/pol.exe"),
        target_dir.join("i686-pc-windows-gnu/release/pol.exe"),
    ];
    // Always track candidate paths even before `crystal-host` is built so subsequent release
    // builds re-run `build.rs` and embed the freshly compiled 32-bit `pol.exe`.
    for cand in &candidates {
        println!("cargo:rerun-if-changed={}", cand.display());
    }

    let auto = if explicit.is_none() && std::env::var("PROFILE").as_deref() == Ok("release") {
        candidates
            .into_iter()
            .filter(|p| p.is_file())
            .max_by_key(|p| {
                fs::metadata(p)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            })
    } else {
        None
    };

    if let Some(src) = explicit.or(auto)
        && let Ok(bytes) = fs::read(&src)
        && !bytes.is_empty()
    {
        fs::write(&dest, bytes).expect("write embedded_pol.exe");
        return;
    }

    if std::env::var("PROFILE").as_deref() == Ok("release")
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
    {
        panic!("Windows release builds require the 32-bit pol.exe host; run scripts/build-release.ps1 or set CRYSTAL_HOST_EXE to a built host");
    }

    // Empty placeholder when `pol.exe` is not pre-built (e.g. debug/check/test runs).
    fs::write(&dest, []).expect("write empty embedded_pol.exe placeholder");
}

/// On `x86_64-unknown-linux-gnu`, wrap C23 `libm.so.6` symbols that glibc 2.35/2.43/2.44 bumped
/// so `crystal` binds their `@GLIBC_2.2.5` versions and runs on Ubuntu 22.04+, Debian 12+,
/// SteamOS / Steam Deck, Fedora, and Bazzite (`max non-WEAK GLIBC <= 2.34`).
fn compile_linux_glibc_math_compat(out_dir: &Path) {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "linux" || arch != "x86_64" || env != "gnu" {
        return;
    }

    const SYMS: &[(&str, &str, &str)] = &[
        ("cosh", "double", "(double x)"),
        ("sinh", "double", "(double x)"),
        ("acoshf", "float", "(float x)"),
        ("coshf", "float", "(float x)"),
        ("sinhf", "float", "(float x)"),
        ("acosf", "float", "(float x)"),
        ("asinf", "float", "(float x)"),
        ("atan2f", "float", "(float y, float x)"),
        ("hypotf", "float", "(float x, float y)"),
    ];

    let c_path = out_dir.join("glibc_compat_math.c");
    let o_path = out_dir.join("glibc_compat_math.o");
    let mut src = String::from("/* Auto-generated GLIBC_2.2.5 libm symbol compatibility wrappers */\n");
    for &(name, ret, params) in SYMS {
        let call_args = if params.contains("y,") {
            "(y, x)"
        } else if params.contains(", float y") {
            "(x, y)"
        } else {
            "(x)"
        };
        src.push_str(&format!(
            "__asm__(\".symver compat_{name},{name}@GLIBC_2.2.5\");\n\
             extern {ret} compat_{name}{params};\n\
             {ret} __wrap_{name}{params} {{ return compat_{name}{call_args}; }}\n"
        ));
    }
    if fs::write(&c_path, src).is_err() {
        return;
    }

    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let ok = Command::new(cc)
        .args(["-O2", "-fPIC", "-fno-builtin", "-c"])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok && o_path.is_file() {
        println!("cargo:rustc-link-arg={}", o_path.display());
        for &(name, _, _) in SYMS {
            println!("cargo:rustc-link-arg=-Wl,--wrap={name}");
        }
        println!("cargo:rustc-link-arg=-lm");
    }
}

fn parse_semver_triplet(ver: &str) -> (u16, u16, u16) {
    let core = ver.split(['-', '+']).next().unwrap_or(ver);
    let mut parts = core.split('.').map(|s| s.parse::<u16>().unwrap_or(0));
    (
        parts.next().unwrap_or(1),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn run_windres(
    bin: &str,
    windres_target: &str,
    rc_file: &Path,
    res_obj: &Path,
) -> bool {
    Command::new(bin)
        .args(["--target", windres_target, "-O", "coff", "-i"])
        .arg(rc_file)
        .arg("-o")
        .arg(res_obj)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_rc(
    bin: impl AsRef<std::ffi::OsStr>,
    res_file: &Path,
    rc_file: &Path,
) -> bool {
    Command::new(bin)
        .args(["/nologo", "/fo"])
        .arg(res_file)
        .arg(rc_file)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn find_windows_sdk_rc() -> Option<PathBuf> {
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(base) = std::env::var_os(var) else {
            continue;
        };
        let bin_root = PathBuf::from(base).join("Windows Kits").join("10").join("bin");
        let Ok(entries) = fs::read_dir(&bin_root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            for arch in ["x64", "x86"] {
                let candidate = dir.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}
