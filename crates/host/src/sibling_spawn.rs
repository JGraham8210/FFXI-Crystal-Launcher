//! Sibling Win32 process spawning (`CreateProcessW` with zeroized secret environment blocks)
//! and Wine hidden-helper trampoline for `Ashita-cli.exe`.

use crate::com::ENV_ASHITA_INJECTED;
use crystal_ipc::{zeroize_string_in_place, ENV_IPC_ADDR, ENV_IPC_TOKEN};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

/// RAII wrapper that volatile-zeroizes every environment value on drop (success or error).
pub struct SecretEnvList(pub Vec<(String, String)>);

impl Drop for SecretEnvList {
    fn drop(&mut self) {
        for (_, val) in &mut self.0 {
            zeroize_string_in_place(val);
        }
    }
}

/// RAII wrapper that volatile-zeroizes a UTF-16 `CreateProcessW` environment block on drop.
struct ZeroizingWideBuf(Vec<u16>);

impl Drop for ZeroizingWideBuf {
    fn drop(&mut self) {
        for slot in &mut self.0 {
            // SAFETY: `slot` is an aligned, writable `u16` element owned by `self.0`.
            unsafe {
                std::ptr::write_volatile(slot, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

/// Validate `HostCommand::SpawnSibling` parameters against empty executables, interior NULs,
/// quotes in `exe`, and malformed override environment keys.
pub(crate) fn validate_sibling_spawn_request(
    exe: &str,
    args: &[String],
    cwd: &str,
    env: &[(String, String)],
) -> Result<(), String> {
    if exe.trim().is_empty() {
        return Err("SpawnSibling rejected: empty executable path".into());
    }
    if exe.contains('\0') {
        return Err("SpawnSibling rejected: executable path contains NUL byte".into());
    }
    if exe.contains('"') {
        return Err("SpawnSibling rejected: executable path contains quote".into());
    }
    if cwd.contains('\0') {
        return Err("SpawnSibling rejected: working directory contains NUL byte".into());
    }
    for arg in args {
        if arg.contains('\0') {
            return Err("SpawnSibling rejected: argument contains NUL byte".into());
        }
    }
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err("SpawnSibling rejected: invalid environment variable name".into());
        }
        if v.contains('\0') {
            return Err("SpawnSibling rejected: environment value contains NUL byte".into());
        }
    }
    Ok(())
}

/// Append one argument using exact Microsoft `CommandLineToArgvW` quoting rules.
pub(crate) fn append_windows_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'"' | b'\r' | b'\n'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Build an exact Win32 `CreateProcessW` `lpCommandLine` string with quoted `argv[0]` and
/// `CommandLineToArgvW`-quoted arguments.
pub(crate) fn build_windows_command_line(exe: &str, args: &[String]) -> String {
    let mut out =
        String::with_capacity(exe.len() + 2 + args.iter().map(|a| a.len() + 3).sum::<usize>());
    out.push('"');
    out.push_str(exe);
    out.push('"');
    for arg in args {
        out.push(' ');
        append_windows_arg(&mut out, arg);
    }
    out
}

/// Return `true` for per-instance Crystal bootstrap environment variables that must never
/// leak from an anchor `pol.exe` into spawned siblings unless explicitly set in `overrides`.
fn is_per_instance_crystal_env_var(name: &str) -> bool {
    name.eq_ignore_ascii_case(ENV_ASHITA_INJECTED)
        || name.eq_ignore_ascii_case(ENV_IPC_ADDR)
        || name.eq_ignore_ascii_case(ENV_IPC_TOKEN)
        || name.eq_ignore_ascii_case("CRYSTAL_EXEC_HIDDEN_EXE")
        || name.eq_ignore_ascii_case("CRYSTAL_EXEC_HIDDEN_ARG")
        || name.eq_ignore_ascii_case("CRYSTAL_EXEC_HIDDEN_DIR")
}

/// Merge a base environment with override entries into a case-insensitively sorted,
/// double-NUL-terminated UTF-16 `CREATE_UNICODE_ENVIRONMENT` block for `CreateProcessW`.
///
/// Strips per-instance Crystal bootstrap variables from `base` (case-insensitively) so anchor
/// session flags like `CRYSTAL_ASHITA_INJECTED=1` never leak into non-Ashita or parked siblings.
pub(crate) fn build_windows_env_block(
    base: &[(String, String)],
    overrides: &[(String, String)],
) -> Result<Vec<u16>, String> {
    let mut merged: BTreeMap<Vec<u16>, (String, String)> = BTreeMap::new();
    for (k, v) in base {
        if k.is_empty()
            || k.contains('\0')
            || v.contains('\0')
            || is_per_instance_crystal_env_var(k)
        {
            continue;
        }
        let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
        merged.insert(sort_key, (k.clone(), v.clone()));
    }
    for (k, v) in overrides {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            for (_, val) in merged.values_mut() {
                zeroize_string_in_place(val);
            }
            return Err("invalid environment override entry".into());
        }
        let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
        if let Some((_, mut prev_val)) = merged.insert(sort_key, (k.clone(), v.clone())) {
            zeroize_string_in_place(&mut prev_val);
        }
    }

    let mut out: Vec<u16> = Vec::new();
    for (_, (k, mut v)) in merged {
        out.extend(k.encode_utf16());
        out.push(b'=' as u16);
        out.extend(v.encode_utf16());
        out.push(0);
        zeroize_string_in_place(&mut v);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    Ok(out)
}

/// Spawn an independent sibling Windows process directly inside the current session/prefix
/// with zero inherited handles and volatile-scrubbed environment secrets.
pub fn spawn_sibling_process(
    exe: String,
    args: Vec<String>,
    cwd: String,
    env: SecretEnvList,
) -> Result<u32, String> {
    validate_sibling_spawn_request(&exe, &args, &cwd, &env.0)?;

    let cmd_line = build_windows_command_line(&exe, &args);
    let base_env: Vec<(String, String)> = std::env::vars().collect();
    let env_block = ZeroizingWideBuf(build_windows_env_block(&base_env, &env.0)?);

    #[cfg(windows)]
    {
        use crate::win32_util::win::to_wide_nul;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
            CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
        };

        let app_wide = to_wide_nul(&exe);
        let mut cmd_wide = to_wide_nul(&cmd_line);
        let cwd_wide = (!cwd.trim().is_empty()).then(|| to_wide_nul(&cwd));

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT;
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                flags,
                env_block.0.as_ptr().cast(),
                cwd_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("CreateProcessW failed (Win32 error {err})"));
        }
        let pid = pi.dwProcessId;
        unsafe {
            if !pi.hThread.is_null() {
                let _ = CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_null() {
                let _ = CloseHandle(pi.hProcess);
            }
        }
        Ok(pid)
    }

    #[cfg(not(windows))]
    {
        let _ = (&cmd_line, &env_block);
        Err("CreateProcessW sibling spawn requires Windows host".into())
    }
}

/// Remove an environment variable from both the Win32 PEB environment block and Rust `std::env`
/// so child processes (`xiris-helper.exe`, addon helpers, browsers) never inherit IPC secrets.
pub fn scrub_env_var(name: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
        let wide = crate::win32_util::win::to_wide_nul(name);
        let _ = SetEnvironmentVariableW(wide.as_ptr(), std::ptr::null());
    }
    // SAFETY: Called synchronously at process startup on the main thread before spawning threads.
    unsafe {
        std::env::remove_var(name);
    }
}

/// Validate `CRYSTAL_EXEC_HIDDEN_EXE` + `CRYSTAL_EXEC_HIDDEN_ARG` so `pol.exe` can never be
/// abused as an unauthenticated hidden-process execution proxy (LOLBin).
#[cfg(any(test, windows))]
pub(crate) fn is_allowed_hidden_helper_target(exe: &str, arg: Option<&str>) -> bool {
    let base = exe.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("");
    if !base.eq_ignore_ascii_case("ashita-cli.exe") {
        return false;
    }
    if let Some(a) = arg
        && (a.is_empty()
            || a.contains(['\\', '/', '\0', '\r', '\n'])
            || a.contains("..")
            || !a.to_ascii_lowercase().ends_with(".ini"))
    {
        return false;
    }
    true
}

/// GUI-subsystem (`#![windows_subsystem = "windows"]`) trampoline strictly for spawning
/// `Ashita-cli.exe` under Wine/Proton with `CREATE_NO_WINDOW` so `conhost.exe` never flashes.
#[cfg(windows)]
pub fn maybe_exec_hidden_helper() -> Option<i32> {
    use crystal_ipc::decode_token_hex;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_EXE")?;
    let arg_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_ARG");
    let dir_os = std::env::var_os("CRYSTAL_EXEC_HIDDEN_DIR");

    scrub_env_var("CRYSTAL_EXEC_HIDDEN_EXE");
    scrub_env_var("CRYSTAL_EXEC_HIDDEN_ARG");
    scrub_env_var("CRYSTAL_EXEC_HIDDEN_DIR");

    let has_valid_ipc = std::env::var_os(ENV_IPC_ADDR).is_some_and(|a| !a.is_empty())
        && std::env::var(ENV_IPC_TOKEN)
            .ok()
            .and_then(|mut hex| {
                let ok = decode_token_hex(&hex).ok();
                zeroize_string_in_place(&mut hex);
                ok
            })
            .is_some();
    let exe_str = exe_os.to_string_lossy();
    let arg_str = arg_os.as_ref().map(|a| a.to_string_lossy());
    if crate::win32_util::detect_wine_version().is_none()
        || !has_valid_ipc
        || !is_allowed_hidden_helper_target(&exe_str, arg_str.as_deref())
        || !std::path::Path::new(&exe_os).is_file()
    {
        scrub_env_var(ENV_IPC_ADDR);
        scrub_env_var(ENV_IPC_TOKEN);
        return Some(1);
    }

    let mut cmd = Command::new(exe_os);
    if let Some(arg) = arg_os
        && !arg.is_empty()
    {
        cmd.arg(arg);
    }
    if let Some(dir) = dir_os
        && !dir.is_empty()
    {
        cmd.current_dir(dir);
    }
    cmd.env_remove("CRYSTAL_EXEC_HIDDEN_EXE")
        .env_remove("CRYSTAL_EXEC_HIDDEN_ARG")
        .env_remove("CRYSTAL_EXEC_HIDDEN_DIR")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Some(cmd.status().ok().and_then(|s| s.code()).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_helper_allowlist_permits_only_ashita_cli_and_safe_boot_ini_arg() {
        assert!(is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some("crystal-v2-acct-1.ini")
        ));
        assert!(is_allowed_hidden_helper_target(
            r"Z:\home\user\Ashita4\ashita-cli.exe",
            None
        ));
        assert!(!is_allowed_hidden_helper_target("powershell.exe", Some("-enc AAA")));
        assert!(!is_allowed_hidden_helper_target(r"C:\Windows\System32\cmd.exe", None));
        assert!(!is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some(r"..\..\evil.ini")
        ));
        assert!(!is_allowed_hidden_helper_target(
            r"C:\Ashita4\Ashita-cli.exe",
            Some("payload.exe")
        ));
    }

    #[test]
    fn windows_command_line_quoting_matches_crt_argv_rules() {
        assert_eq!(
            build_windows_command_line(r"C:\Program Files (x86)\POL\pol.exe", &[]),
            r#""C:\Program Files (x86)\POL\pol.exe""#
        );
        let args = vec![
            "--flag".into(),
            String::new(),
            "hello world".into(),
            r#"a "quoted" arg"#.into(),
            r"C:\Program Files\FFXI\".into(),
            r#"foo\"bar"#.into(),
            r"plain\path\no_space".into(),
        ];
        assert_eq!(
            build_windows_command_line(r"C:\POL\pol.exe", &args),
            concat!(
                r#""C:\POL\pol.exe" "#,
                r#"--flag "" "hello world" "#,
                r#""a \"quoted\" arg" "#,
                r#""C:\Program Files\FFXI\\" "#,
                r#""foo\\\"bar" "#,
                r#"plain\path\no_space"#
            )
        );
    }

    #[test]
    fn windows_env_block_merges_case_insensitively_sorts_and_double_terminates() {
        let base = vec![
            ("SystemRoot".into(), r"C:\Windows".into()),
            ("Path".into(), r"C:\Windows\System32".into()),
            ("ALPHA".into(), "1".into()),
        ];
        let overrides = vec![
            ("PATH".into(), r"C:\Custom;C:\Windows\System32".into()),
            ("beta".into(), "two".into()),
        ];
        let block = build_windows_env_block(&base, &overrides).expect("valid env block");
        assert!(block.ends_with(&[0, 0]));

        let decoded: Vec<String> = block[..block.len() - 2]
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            decoded,
            vec![
                "ALPHA=1",
                "beta=two",
                r"PATH=C:\Custom;C:\Windows\System32",
                r"SystemRoot=C:\Windows",
            ]
        );

        let empty_block = build_windows_env_block(&[], &[]).expect("empty env block");
        assert_eq!(empty_block, vec![0, 0]);
        assert!(build_windows_env_block(&base, &[("BAD=KEY".into(), "x".into())]).is_err());
    }

    #[test]
    fn windows_env_block_strips_per_instance_crystal_vars_from_base_only() {
        let base = vec![
            ("SystemRoot".into(), r"C:\Windows".into()),
            ("CRYSTAL_ASHITA_INJECTED".into(), "1".into()),
            ("crystal_ipc_addr".into(), "127.0.0.1:11111".into()),
            ("Crystal_Ipc_Token".into(), "stale_anchor_secret".into()),
            ("CRYSTAL_EXEC_HIDDEN_EXE".into(), "Ashita-cli.exe".into()),
            ("crystal_exec_hidden_arg".into(), "boot.ini".into()),
            ("CRYSTAL_EXEC_HIDDEN_DIR".into(), r"C:\Ashita4".into()),
        ];

        let non_ashita = build_windows_env_block(
            &base,
            &[("CRYSTAL_IPC_ADDR".into(), "127.0.0.1:22222".into())],
        )
        .expect("sibling env block");
        let decoded: Vec<String> = non_ashita[..non_ashita.len() - 2]
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            decoded,
            vec![
                "CRYSTAL_IPC_ADDR=127.0.0.1:22222",
                r"SystemRoot=C:\Windows",
            ]
        );

        let ashita = build_windows_env_block(
            &base,
            &[
                ("CRYSTAL_ASHITA_INJECTED".into(), "1".into()),
                ("CRYSTAL_IPC_TOKEN".into(), "fresh_sibling_token".into()),
            ],
        )
        .expect("ashita sibling env block");
        let decoded_ashita: Vec<String> = ashita[..ashita.len() - 2]
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();
        assert_eq!(
            decoded_ashita,
            vec![
                "CRYSTAL_ASHITA_INJECTED=1",
                "CRYSTAL_IPC_TOKEN=fresh_sibling_token",
                r"SystemRoot=C:\Windows",
            ]
        );
    }

    #[test]
    fn sibling_spawn_validation_rejects_empty_exe_quotes_and_nul_bytes() {
        assert!(validate_sibling_spawn_request(r"C:\POL\pol.exe", &[], r"C:\POL", &[]).is_ok());
        assert!(validate_sibling_spawn_request("   ", &[], "", &[]).is_err());
        assert!(validate_sibling_spawn_request("pol\0.exe", &[], "", &[]).is_err());
        assert!(validate_sibling_spawn_request(r#""C:\POL\pol.exe""#, &[], "", &[]).is_err());
        assert!(
            validate_sibling_spawn_request(r"C:\POL\pol.exe", &["ok\0bad".into()], "", &[])
                .is_err()
        );
        assert!(
            validate_sibling_spawn_request(r"C:\POL\pol.exe", &[], "C:\\POL\0", &[]).is_err()
        );
        assert!(validate_sibling_spawn_request(
            r"C:\POL\pol.exe",
            &[],
            "",
            &[("".into(), "v".into())]
        )
        .is_err());
        assert!(validate_sibling_spawn_request(
            r"C:\POL\pol.exe",
            &[],
            "",
            &[("A=B".into(), "v".into())]
        )
        .is_err());
        assert!(validate_sibling_spawn_request(
            r"C:\POL\pol.exe",
            &[],
            "",
            &[("TOKEN".into(), "a\0b".into())]
        )
        .is_err());
    }
}
