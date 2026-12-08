use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn compile_shim(cc: &str, extra_args: &[&str], src_c: &Path, src_def: &Path, out_dll: &Path) {
    let output = Command::new(cc)
        .args([
            "-shared",
            "-O2",
            "-Wall",
            "-Wextra",
            "-DINITGUID",
            "-static-libgcc",
            "-fstack-protector-strong",
            "-Wl,--dynamicbase",
            "-Wl,--nxcompat",
        ])
        .args(extra_args)
        .arg(src_c)
        .arg(src_def)
        .arg("-o")
        .arg(out_dll)
        .args(["-luuid", "-Wl,-Bstatic", "-lssp", "-Wl,-Bdynamic", "-s"])
        .output();

    match output {
        Ok(out) if out.status.success() && out_dll.is_file() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let first_line = stderr.lines().next().unwrap_or("compiler returned non-zero");
            println!(
                "cargo:warning={cc} failed building {} ({}): {first_line}",
                out_dll.file_name().unwrap_or_default().to_string_lossy(),
                out.status
            );
            let _ = fs::write(out_dll, []);
        }
        Err(err) => {
            println!(
                "cargo:warning={cc} not available ({err}); XIris Linux D3D12 shim '{}' disabled",
                out_dll.file_name().unwrap_or_default().to_string_lossy()
            );
            // Keep builds green on minimal Linux environments without mingw-w64 installed.
            let _ = fs::write(out_dll, []);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=shims/xiris_d3d12_shim.c");
    println!("cargo:rerun-if-changed=shims/xiris_d3d12_shim.def");
    println!("cargo:rerun-if-env-changed=PATH");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_dll32 = out_dir.join("xiris_d3d12_shim32.dll");
    let out_dll64 = out_dir.join("xiris_d3d12_shim64.dll");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    // Only build the 32-bit/64-bit Linux/Proton cross-process D3D12 shims on non-Windows hosts.
    if target_os == "windows" {
        let _ = fs::write(&out_dll32, []);
        let _ = fs::write(&out_dll64, []);
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let src_c = manifest_dir.join("shims/xiris_d3d12_shim.c");
    let src_def = manifest_dir.join("shims/xiris_d3d12_shim.def");

    compile_shim(
        "i686-w64-mingw32-gcc",
        &["-Wl,--kill-at", "-Wl,--enable-stdcall-fixup"],
        &src_c,
        &src_def,
        &out_dll32,
    );
    compile_shim(
        "x86_64-w64-mingw32-gcc",
        &["-Wl,--high-entropy-va"],
        &src_c,
        &src_def,
        &out_dll64,
    );
}
