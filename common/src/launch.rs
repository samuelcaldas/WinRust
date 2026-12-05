//! Starting things the way the shell does, without relying on Explorer being the shell.
//!
//! `explorer.exe <target>` is how WinRust hands most targets over: it starts paths, shortcuts, shell addresses and protocol
//! URIs (`ms-settings:`) with the desktop user's normal, unelevated token. A program is the exception — Explorer treats it
//! as a path to show, and when Explorer is not the shell (WinRust replaces it: see `rust-explorer`) the command only opens
//! a folder window and Windows never starts the program. That is why "Terminal" in the Win+X menu opened the file manager,
//! and why the installer's own "start it now" steps started nothing at all.
//!
//! [`program`] starts those the way Explorer would. From an elevated caller (the bar runs as admin, so does the installer)
//! the program gets the session's own token, borrowed from sihost.exe (or Explorer), so it can still ask UAC for more.
//! `runas /trustlevel:0x20000` made a "basic user" token out of the caller's admin one instead, and UAC cannot raise that:
//! an app opened from the bar that asked for admin rights got a copy without them, quietly (WinRust Disk relaunched
//! itself that way forever). Other callers keep `runas /trustlevel`; ShellExecuteW is the last resort.

use std::process::Command;

/// CreateProcessW flag: no console window for the helper.
const NO_WINDOW: u32 = 0x0800_0000;

/// The extensions Explorer, not being the shell, opens as a folder instead of starting the program.
const PROGRAM_EXTS: [&str; 7] = ["exe", "com", "scr", "bat", "cmd", "msc", "cpl"];

fn ext_of(target: &str) -> String {
    match target.trim().trim_matches('"').rsplit_once('.') {
        Some((_, ext)) => ext.trim().to_ascii_lowercase(),
        None => String::new(),
    }
}

/// True for the targets [`program`] has to start itself: `wt.exe`, `taskmgr.exe`, `devmgmt.msc`, `powercfg.cpl`, a `.bat`.
pub fn is_program(target: &str) -> bool {
    let t = target.trim().trim_matches('"');
    if t.is_empty() || is_uri(t) {
        return false;
    }
    PROGRAM_EXTS.contains(&ext_of(t).as_str())
}

/// A protocol URI or a shell address: the shell's, even when its host name ends in `.com` like an exe would.
fn is_uri(t: &str) -> bool {
    if t.contains("://") || t.starts_with("::") {
        return true;
    }
    match t.find(':') {
        Some(i) if (1..8).contains(&i) && !(i == 1 && (t[i + 1..].starts_with('\\') || t[i + 1..].starts_with('/'))) => {
            t[..i].chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
        }
        _ => false,
    }
}

/// Starts a program with the desktop user's normal token, without a UAC prompt: true when something was started.
/// `runas` starts executables only (it cannot pass them arguments), so the console and control-panel files go through the
/// shell's own association, which is also where their elevation comes from.
pub fn program(target: &str) -> bool {
    program_with_args(target, "", None)
}

/// Quotes a single argument for Windows `CommandLineToArgvW` / CRT parsing,
/// doubling any backslashes immediately preceding `"` and any trailing backslashes
/// before the closing `"`.
pub fn quote_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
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
    out
}

fn strip_outer_quotes(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Formats `target` and optional `args` into a Windows command line.
pub fn build_cmdline(target: &str, args: &str) -> String {
    let target = strip_outer_quotes(target);
    let quoted = quote_arg(target);
    let args = args.trim();
    if args.is_empty() {
        quoted
    } else {
        format!("{quoted} {args}")
    }
}

fn format_runas_raw_arg(cmdline: &str) -> String {
    format!("/trustlevel:0x20000 {}", quote_arg(cmdline))
}

/// Drops Administrator privileges via `runas /trustlevel:0x20000` for a pre-formatted command line.
pub fn runas_unelevated(cmdline: &str, workdir: Option<&str>) -> bool {
    use std::os::windows::process::CommandExt;
    let cmdline = cmdline.trim();
    if cmdline.is_empty() {
        return false;
    }
    let mut cmd = Command::new("runas");
    cmd.raw_arg(format_runas_raw_arg(cmdline));
    if let Some(wd) = workdir.map(str::trim).filter(|d| !d.is_empty() && std::path::Path::new(d).is_dir()) {
        cmd.current_dir(wd);
    }
    cmd.creation_flags(NO_WINDOW).spawn().is_ok()
}

fn spawn_cmdline(cmdline: &str, workdir: Option<&str>, flags: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW},
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let mut cmd = wide(cmdline);
    let dir = workdir
        .map(str::trim)
        .filter(|d| !d.is_empty() && std::path::Path::new(d).is_dir())
        .map(&wide);
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | flags,
            std::ptr::null(),
            dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            &si,
            &mut pi,
        ) != 0;
        if ok {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        ok
    }
}

/// Starts `cmdline` without Administrator privileges: when elevated, tries the session shell's token
/// (`as_session_user_cmd`) first and falls back to `runas /trustlevel:0x20000` (`runas_unelevated`) so
/// admin rights never leak. When already unelevated, spawns `cmdline` directly.
pub fn unelevated_cmd(cmdline: &str, workdir: Option<&str>) -> bool {
    let cmdline = cmdline.trim();
    if cmdline.is_empty() {
        return false;
    }
    if elevated() {
        return as_session_user_cmd(cmdline, workdir) || runas_unelevated(cmdline, workdir);
    }
    spawn_cmdline(cmdline, workdir, NO_WINDOW)
}

/// Starts a program (optionally with arguments and working directory) with the desktop user's normal token.
/// Never falls back to raw elevated `ShellExecuteW` for executables or batch scripts when running elevated.
pub fn program_with_args(target: &str, args: &str, workdir: Option<&str>) -> bool {
    use std::os::windows::process::CommandExt;
    let target = target.trim().trim_matches('"');
    if target.is_empty() {
        return false;
    }
    let ext = ext_of(target);
    let args_trimmed = args.trim();
    let cmdline = build_cmdline(target, args_trimmed);
    if matches!(ext.as_str(), "exe" | "com" | "scr") {
        if elevated() {
            return as_session_user_cmd(&cmdline, workdir) || runas_unelevated(&cmdline, workdir);
        }
        let mut cmd = Command::new(target);
        if !args_trimmed.is_empty() {
            cmd.raw_arg(args_trimmed);
        }
        if let Some(wd) = workdir.map(str::trim).filter(|d| !d.is_empty() && std::path::Path::new(d).is_dir()) {
            cmd.current_dir(wd);
        }
        return cmd.spawn().is_ok();
    }
    if matches!(ext.as_str(), "bat" | "cmd") && elevated() {
        let bat_cmd = format!("cmd.exe /c {cmdline}");
        return as_session_user_cmd(&bat_cmd, workdir) || runas_unelevated(&bat_cmd, workdir);
    }
    shell_execute_with(target, args_trimmed, workdir)
}

/// This process really has admin rights: the Administrators group is on. The "basic user" token says it is elevated too
/// (High integrity), but there the group is deny-only.
fn elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// Donor process rank in `as_session_user_cmd`: lower is preferred, and unelevated donors always beat elevated ones.
fn donor_rank(exe_lower: &str) -> Option<u8> {
    match exe_lower {
        "sihost.exe" => Some(0),
        "explorer.exe" => Some(1),
        "rs-shell.exe" => Some(2),
        "rust-explorer.exe" => Some(3),
        "winxshell.exe" => Some(4),
        _ => None,
    }
}

/// Starts `cmdline` with the token of the session's own shell host (`sihost.exe`, `explorer.exe`, `rs-shell.exe`,
/// `rust-explorer.exe`, `winxshell.exe`). Needs an elevated caller (`CreateProcessWithTokenW` wants `SeImpersonatePrivilege`).
pub fn as_session_user_cmd(cmdline: &str, workdir: Option<&str>) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{DuplicateTokenEx, GetTokenInformation, SecurityImpersonation, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation, TokenPrimary},
        System::{
            Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, OpenProcess, OpenProcessToken, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW},
        },
    };
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    unsafe {
        let mut mine = 0u32;
        ProcessIdToSessionId(std::process::id(), &mut mine);
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            return false;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut donors: Vec<(u8, u8, u32)> = vec![];
        let mut more = Process32FirstW(snap, &mut pe) != 0;
        while more {
            let name = String::from_utf16_lossy(&pe.szExeFile[..pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0)]).to_lowercase();
            let mut s = u32::MAX;
            if let Some(r) = donor_rank(&name)
                && ProcessIdToSessionId(pe.th32ProcessID, &mut s) != 0
                && s == mine
            {
                let mut is_elev: u8 = 1;
                let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pe.th32ProcessID);
                if !p.is_null() {
                    let mut tok: HANDLE = std::ptr::null_mut();
                    if OpenProcessToken(p, TOKEN_QUERY, &mut tok) != 0 {
                        let (mut e, mut n) = (TOKEN_ELEVATION { TokenIsElevated: 0 }, 0u32);
                        if GetTokenInformation(tok, TokenElevation, &mut e as *mut _ as _, size_of::<TOKEN_ELEVATION>() as u32, &mut n) != 0 {
                            is_elev = if e.TokenIsElevated != 0 { 1 } else { 0 };
                        }
                        CloseHandle(tok);
                    }
                    CloseHandle(p);
                }
                donors.push((is_elev, r, pe.th32ProcessID));
            }
            more = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
        donors.sort();
        let dir = workdir
            .map(str::trim)
            .filter(|d| !d.is_empty() && std::path::Path::new(d).is_dir())
            .map(&wide)
            .or_else(|| std::env::var("USERPROFILE").ok().map(|d| wide(&d)))
            .unwrap_or_else(|| vec![0]);
        for (_, _, pid) in donors {
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if p.is_null() {
                continue;
            }
            let (mut tok, mut prim): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
            let got = OpenProcessToken(p, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &mut tok) != 0;
            CloseHandle(p);
            if !got {
                continue;
            }
            let dup = DuplicateTokenEx(tok, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut prim) != 0;
            CloseHandle(tok);
            if !dup {
                continue;
            }
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let mut cmd = wide(cmdline);
            let ok = CreateProcessWithTokenW(prim, 0, std::ptr::null(), cmd.as_mut_ptr(), CREATE_UNICODE_ENVIRONMENT, std::ptr::null(), dir.as_ptr(), &si, &mut pi) != 0;
            CloseHandle(prim);
            if ok {
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                return true;
            }
        }
        false
    }
}

/// The shell's own "open" association: the last resort, and the normal way for `.msc` / `.cpl`.
fn shell_execute_with(target: &str, args: &str, workdir: Option<&str>) -> bool {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{UI::Shell::ShellExecuteW, UI::WindowsAndMessaging::SW_SHOWNORMAL};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(target));
    let par = (!args.is_empty()).then(|| wide(args));
    let dir = workdir.map(str::trim).filter(|d| !d.is_empty()).map(&wide);
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            par.as_ref().map_or(null(), |w| w.as_ptr()),
            dir.as_ref().map_or(null(), |w| w.as_ptr()),
            SW_SHOWNORMAL,
        ) as isize > 32
    }
}

#[cfg(test)]
mod tests {
    use super::{build_cmdline, donor_rank, format_runas_raw_arg, is_program, quote_arg};

    #[test]
    fn programs_are_told_from_shell_targets() {
        for p in ["wt.exe", "taskmgr.exe", r"C:\Windows\System32\taskmgr.exe", "devmgmt.msc", "powercfg.cpl"] {
            assert!(is_program(p), "{p} is a program");
        }
        // these go through explorer.exe like before: it hands them to the shell without needing to be the shell
        for p in ["shell:MyComputerFolder", "ms-settings:", "https://example.com", r"C:\Users", "app.lnk", "regedit"] {
            assert!(!is_program(p), "{p} is not a program");
        }
    }

    #[test]
    fn donor_lookup_includes_wcos_shells_in_priority_order() {
        assert_eq!(donor_rank("sihost.exe"), Some(0));
        assert_eq!(donor_rank("explorer.exe"), Some(1));
        assert_eq!(donor_rank("rs-shell.exe"), Some(2));
        assert_eq!(donor_rank("rust-explorer.exe"), Some(3));
        assert_eq!(donor_rank("winxshell.exe"), Some(4));
        assert_eq!(donor_rank("notepad.exe"), None);
    }

    #[test]
    fn quote_arg_handles_trailing_backslashes_spaces_and_quotes() {
        assert_eq!(quote_arg(r"C:\"), r#""C:\\""#);
        assert_eq!(quote_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
        assert_eq!(quote_arg(r#"arg with "quotes" and spaces"#), r#""arg with \"quotes\" and spaces""#);
        assert_eq!(quote_arg(r#"a\"b\"#), r#""a\\\"b\\""#);
        assert_eq!(quote_arg(""), r#""""#);
    }

    #[test]
    fn build_cmdline_quotes_target_and_appends_args() {
        assert_eq!(build_cmdline(r#"C:\Program Files\App\app.exe"#, ""), r#""C:\Program Files\App\app.exe""#);
        assert_eq!(build_cmdline(r#""C:\App\app.exe""#, "  --flag 1 "), r#""C:\App\app.exe" --flag 1"#);
        assert_eq!(build_cmdline(r#"C:\Dir\"#, r#""C:\\""#), r#""C:\Dir\\" "C:\\""#);
    }

    #[test]
    fn runas_raw_arg_escapes_embedded_quotes_and_trailing_backslashes() {
        let cmdline = build_cmdline(r#"C:\Program Files\rust-explorer\rust-explorer.exe"#, &quote_arg(r"C:\"));
        assert_eq!(
            format_runas_raw_arg(&cmdline),
            r#"/trustlevel:0x20000 "\"C:\Program Files\rust-explorer\rust-explorer.exe\" \"C:\\\\\"""#
        );
        let cmdline2 = build_cmdline(r#"C:\App\tool.exe"#, &quote_arg(r#"hello "world"\"#));
        assert_eq!(
            format_runas_raw_arg(&cmdline2),
            r#"/trustlevel:0x20000 "\"C:\App\tool.exe\" \"hello \\\"world\\\"\\\\\"""#
        );
    }
}
