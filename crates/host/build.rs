use std::path::PathBuf;
use std::process::Command;

fn parse_version_quad(ver: &str) -> (u16, u16, u16, u16) {
    let core = ver.split(['-', '+']).next().unwrap_or("1.3.0");
    let mut nums = core.split('.').map(|s| s.parse::<u16>().unwrap_or(0));
    (
        nums.next().unwrap_or(1),
        nums.next().unwrap_or(3),
        nums.next().unwrap_or(0),
        nums.next().unwrap_or(0),
    )
}

fn build_manifest_xml(ver_quad_dot: &str, arch: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="{ver_quad_dot}" processorArchitecture="{arch}" name="CrystalLauncher.PolHost" type="win32"/>
  <description>Crystal Launcher PlayOnline and FINAL FANTASY XI Game Host</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
      <supportedOS Id="{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}"/>
      <supportedOS Id="{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#
    )
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if os == "windows" {
        if env == "msvc" {
            if target == "x86" {
                // Essential for 32-bit FFXI + HD DAT mods + Windower/Ashita + dgVoodoo2/ReShade (4 GiB VA space).
                println!("cargo:rustc-link-arg=/LARGEADDRESSAWARE");
            }
            println!("cargo:rustc-link-arg=/DYNAMICBASE");
            println!("cargo:rustc-link-arg=/NXCOMPAT");
        } else if env == "gnu" {
            if target == "x86" {
                println!("cargo:rustc-link-arg=-Wl,--large-address-aware");
            } else if target == "x86_64" {
                println!("cargo:rustc-link-arg=-Wl,--high-entropy-va");
            }
            println!("cargo:rustc-link-arg=-Wl,--dynamicbase");
            println!("cargo:rustc-link-arg=-Wl,--nxcompat");
            println!("cargo:rustc-link-arg=-static-libgcc");
        }
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest_dir.join("../../assets/crystal.ico");
    println!("cargo:rerun-if-changed={}", ico.display());

    if os != "windows" {
        return;
    }

    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.3.0".into());
    let (v1, v2, v3, v4) = parse_version_quad(&pkg_ver);
    let ver_quad_dot = format!("{v1}.{v2}.{v3}.{v4}");
    let manifest_arch = match target.as_str() {
        "x86" => "x86",
        "x86_64" => "amd64",
        _ => "*",
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let manifest_file = out_dir.join("pol.manifest");
    let _ = std::fs::write(
        &manifest_file,
        build_manifest_xml(&ver_quad_dot, manifest_arch),
    );

    let rc_file = out_dir.join("pol.rc");
    let manifest_escaped = manifest_file.to_string_lossy().replace('\\', "\\\\");
    let mut rc_body = String::new();
    if ico.exists() {
        let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
        rc_body.push_str(&format!("1 ICON \"{ico_escaped}\"\n"));
    }
    // 24 == RT_MANIFEST, 1 == CREATEPROCESS_MANIFEST_RESOURCE_ID
    rc_body.push_str(&format!("1 24 \"{manifest_escaped}\"\n\n"));
    rc_body.push_str(&format!(
        "1 VERSIONINFO\n\
FILEVERSION {v1},{v2},{v3},{v4}\n\
PRODUCTVERSION {v1},{v2},{v3},{v4}\n\
FILEFLAGSMASK 0x3fL\n\
FILEFLAGS 0x0L\n\
FILEOS 0x40004L\n\
FILETYPE 0x1L\n\
FILESUBTYPE 0x0L\n\
BEGIN\n\
    BLOCK \"StringFileInfo\"\n\
    BEGIN\n\
        BLOCK \"040904B0\"\n\
        BEGIN\n\
            VALUE \"CompanyName\", \"Crystal Launcher\\0\"\n\
            VALUE \"FileDescription\", \"Crystal Launcher PlayOnline/FFXI 32-bit Host\\0\"\n\
            VALUE \"FileVersion\", \"{ver_quad_dot}\\0\"\n\
            VALUE \"InternalName\", \"pol.exe\\0\"\n\
            VALUE \"OriginalFilename\", \"pol.exe\\0\"\n\
            VALUE \"ProductName\", \"Crystal Launcher\\0\"\n\
            VALUE \"ProductVersion\", \"{pkg_ver}\\0\"\n\
        END\n\
    END\n\
    BLOCK \"VarFileInfo\"\n\
    BEGIN\n\
        VALUE \"Translation\", 0x0409, 1200\n\
    END\n\
END\n"
    ));
    let _ = std::fs::write(&rc_file, rc_body);

    if env == "gnu" {
        let res_obj = out_dir.join("pol_res.o");
        let windres_target = if target == "x86" { "pe-i386" } else { "pe-x86-64" };
        let compiled = Command::new("i686-w64-mingw32-windres")
            .args(["--target", windres_target, "-O", "coff", "-i"])
            .arg(&rc_file)
            .arg("-o")
            .arg(&res_obj)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || Command::new("windres")
                .args(["--target", windres_target, "-O", "coff", "-i"])
                .arg(&rc_file)
                .arg("-o")
                .arg(&res_obj)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if compiled && res_obj.exists() {
            println!("cargo:rustc-link-arg-bin=pol={}", res_obj.display());
        }
    } else {
        let res_file = out_dir.join("pol.res");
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
            println!("cargo:rustc-link-arg-bin=pol={}", res_file.display());
        }
    }
}

fn run_rc(
    bin: impl AsRef<std::ffi::OsStr>,
    res_file: &std::path::Path,
    rc_file: &std::path::Path,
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
        let Ok(entries) = std::fs::read_dir(&bin_root) else {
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
