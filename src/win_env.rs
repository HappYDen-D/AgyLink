use std::path::PathBuf;

/// Private environment variable read by patched Antigravity Go binaries (`agy.exe`, `language_server.exe`).
/// Same 11-byte length as `https_proxy`; leaves system `HTTPS_PROXY` completely untouched.
pub const PROXY_ENV_NAME: &str = "AG_LS_PROXY";

/// Exact Win32 window title shared across viewport creation, single-instance activation, and tray wake/quit.
pub const WINDOW_TITLE: &str = "AgyLink // Route Switchboard";

const AUTOSTART_VALUE_NAME: &str = "AgyLink";

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, HANDLE, HWND, INVALID_HANDLE_VALUE,
        LPARAM,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, GetCurrentProcessId, OpenProcess, TerminateProcess, WaitForSingleObject,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, FindWindowW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
        PostMessageW, SendMessageTimeoutW, SetForegroundWindow, ShowWindow, HWND_BROADCAST,
        SMTO_ABORTIFHUNG, SW_RESTORE, SW_SHOW, WM_CLOSE, WM_SETTINGCHANGE,
    };
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
    use winreg::RegKey;

    pub struct SingleInstanceGuard(HANDLE);

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct EnumSearch {
        pid: u32,
        found: HWND,
    }

    unsafe extern "system" fn enum_own_window_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam as *mut EnumSearch);
        let mut wpid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut wpid);
        if wpid != state.pid {
            return 1;
        }
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title.contains("AgyLink") {
                state.found = hwnd;
                return 0;
            }
        }
        1
    }

    fn find_own_main_hwnd() -> HWND {
        let mut search = EnumSearch {
            pid: unsafe { GetCurrentProcessId() },
            found: std::ptr::null_mut(),
        };
        unsafe {
            EnumWindows(Some(enum_own_window_proc), &mut search as *mut EnumSearch as LPARAM);
        }
        if !search.found.is_null() {
            return search.found;
        }
        find_any_main_hwnd()
    }

    fn find_any_main_hwnd() -> HWND {
        for candidate in [WINDOW_TITLE, "AgyLink"] {
            let title = to_wide_null(candidate);
            let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
            if !hwnd.is_null() {
                return hwnd;
            }
        }
        std::ptr::null_mut()
    }

    pub fn show_main_window() -> bool {
        let hwnd = find_own_main_hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        true
    }

    /// Wakes a hidden Win32 window belonging to this process and posts `WM_CLOSE` so `winit`/`eframe`
    /// immediately exits sleep and runs clean shutdown (dropping `TrayIcon` without ghost icons).
    pub fn post_close_main_window() -> bool {
        let hwnd = find_own_main_hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        true
    }

    /// Ensures only one GUI instance of AgyLink runs per user session.
    /// If another instance is already running (even hidden in the tray), activates its window and returns `None`.
    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let name = to_wide_null("Local\\AgyLink.SingleInstance.v1");
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return Some(SingleInstanceGuard(std::ptr::null_mut()));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                let hwnd = find_any_main_hwnd();
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_SHOW);
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                return None;
            }
            Some(SingleInstanceGuard(handle))
        }
    }

    pub fn is_main_window_visible() -> bool {
        let hwnd = find_own_main_hwnd();
        !hwnd.is_null() && unsafe { IsWindowVisible(hwnd) != 0 }
    }

    /// Reads Windows Internet Settings system proxy if enabled (e.g. set by v2rayN / Hiddify / Clash).
    pub fn get_windows_system_proxy() -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                KEY_READ,
            )
            .ok()?;
        let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        if enabled == 0 {
            return None;
        }
        let raw: String = key.get_value("ProxyServer").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Handle both "127.0.0.1:10809" and "http=127.0.0.1:10809;https=127.0.0.1:10809"
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some(rest) = p.strip_prefix("https=") {
                return Some(rest.trim().to_string());
            }
            if let Some(rest) = p.strip_prefix("socks=") {
                return Some(format!("socks5h://{}", rest.trim()));
            }
        }
        if !trimmed.contains('=') {
            return Some(trimmed.to_string());
        }
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some(rest) = p.strip_prefix("http=") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn broadcast_env_change() {
        let wide = to_wide_null("Environment");
        let mut result: usize = 0;
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2000,
                &mut result,
            );
        }
    }

    pub fn get_user_proxy_env() -> Option<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let env = hkcu.open_subkey_with_flags("Environment", KEY_READ).ok()?;
        let val: String = env.get_value(PROXY_ENV_NAME).ok()?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn set_user_proxy_env(proxy_url: &str) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (env, _) = hkcu
            .create_subkey("Environment")
            .map_err(|e| format!("cannot open HKCU\\Environment: {e}"))?;
        env.set_value(PROXY_ENV_NAME, &proxy_url)
            .map_err(|e| format!("cannot set {PROXY_ENV_NAME}: {e}"))?;
        // Mirror into our own process environment so child launches inherit it immediately.
        std::env::set_var(PROXY_ENV_NAME, proxy_url);
        broadcast_env_change();
        Ok(())
    }

    pub fn clear_user_proxy_env() -> Result<(), String> {
        std::env::remove_var(PROXY_ENV_NAME);
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(env) = hkcu.open_subkey_with_flags("Environment", KEY_SET_VALUE) else {
            return Ok(());
        };
        match env.delete_value(PROXY_ENV_NAME) {
            Ok(()) => {
                broadcast_env_change();
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("cannot remove {PROXY_ENV_NAME}: {e}")),
        }
    }

    pub fn is_autostart_enabled() -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(run) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ,
        ) else {
            return false;
        };
        let val: Result<String, _> = run.get_value(AUTOSTART_VALUE_NAME);
        val.map(|v| !v.trim().is_empty()).unwrap_or(false)
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (run, _) = hkcu
            .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
            .map_err(|e| format!("cannot open Run registry key: {e}"))?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("cannot resolve executable path: {e}"))?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            run.set_value(AUTOSTART_VALUE_NAME, &cmd)
                .map_err(|e| format!("cannot enable autostart: {e}"))
        } else {
            match run.delete_value(AUTOSTART_VALUE_NAME) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("cannot disable autostart: {e}")),
            }
        }
    }

    const TARGET_PROC_NAMES: &[&str] = &[
        "agy.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
        "antigravity.exe",
        "antigravity ide.exe",
    ];

    fn enumerate_target_procs() -> Vec<(u32, String)> {
        let mut found = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return found;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    let lower = name.to_ascii_lowercase();
                    if TARGET_PROC_NAMES.contains(&lower.as_str()) {
                        found.push((entry.th32ProcessID, name));
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        found
    }

    pub fn running_antigravity_processes() -> Vec<String> {
        let mut names: Vec<String> = enumerate_target_procs()
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        names.sort_by_key(|a| a.to_ascii_lowercase());
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        names
    }

    pub fn terminate_antigravity_processes() -> Result<usize, String> {
        let procs = enumerate_target_procs();
        let mut closed = 0usize;
        for (pid, _) in procs {
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
                if handle.is_null() {
                    continue;
                }
                if TerminateProcess(handle, 0) != 0 {
                    let _ = WaitForSingleObject(handle, 3000);
                    closed += 1;
                }
                CloseHandle(handle);
            }
        }
        if closed > 0 {
            std::thread::sleep(std::time::Duration::from_millis(350));
        }
        Ok(closed)
    }

    /// Launches Antigravity desktop app (`Antigravity.exe`) directly with `AG_LS_PROXY` injected
    /// into its process environment, bypassing Windows 11 Explorer `WM_SETTINGCHANGE` cache delays.
    pub fn launch_antigravity_with_proxy(
        manager_ls_path: Option<&std::path::Path>,
        proxy_url: &str,
    ) -> Result<PathBuf, String> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(ls) = manager_ls_path {
            // ...\Antigravity\resources\bin\language_server.exe -> ...\Antigravity\Antigravity.exe
            if let Some(root) = ls.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                candidates.push(root.join("Antigravity.exe"));
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let b = PathBuf::from(local).join("Programs");
            candidates.push(b.join("antigravity").join("Antigravity.exe"));
            candidates.push(b.join("Antigravity").join("Antigravity.exe"));
        }
        for dir in registry_antigravity_install_dirs() {
            candidates.push(dir.join("Antigravity.exe"));
        }
        let exe = candidates
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| "Не найден Antigravity.exe — откройте приложение вручную".to_string())?;

        std::process::Command::new(&exe)
            .env(PROXY_ENV_NAME, proxy_url)
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1")
            .spawn()
            .map_err(|e| format!("Не удалось запустить {}: {e}", exe.display()))?;
        Ok(exe)
    }

    pub fn registry_antigravity_install_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let roots = [
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ];
        for (hive, sub) in roots {
            let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(sub, KEY_READ) else {
                continue;
            };
            for sub_name in key.enum_keys().flatten() {
                let Ok(item) = key.open_subkey_with_flags(&sub_name, KEY_READ) else {
                    continue;
                };
                let display: String = item.get_value("DisplayName").unwrap_or_default();
                if !display.to_ascii_lowercase().contains("antigravity") {
                    continue;
                }
                let loc: String = item.get_value("InstallLocation").unwrap_or_default();
                let trimmed = loc.trim();
                if !trimmed.is_empty() {
                    let p = PathBuf::from(trimmed);
                    if p.is_dir() {
                        dirs.push(p);
                    }
                }
            }
        }
        dirs
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub struct SingleInstanceGuard;
    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        Some(SingleInstanceGuard)
    }
    pub fn is_main_window_visible() -> bool {
        true
    }
    pub fn show_main_window() -> bool {
        true
    }
    pub fn post_close_main_window() -> bool {
        false
    }
    pub fn get_windows_system_proxy() -> Option<String> {
        None
    }
    pub fn get_user_proxy_env() -> Option<String> {
        std::env::var(PROXY_ENV_NAME).ok()
    }
    pub fn set_user_proxy_env(_proxy_url: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn clear_user_proxy_env() -> Result<(), String> {
        Ok(())
    }
    pub fn is_autostart_enabled() -> bool {
        false
    }
    pub fn set_autostart(_enabled: bool) -> Result<(), String> {
        Ok(())
    }
    pub fn running_antigravity_processes() -> Vec<String> {
        Vec::new()
    }
    pub fn terminate_antigravity_processes() -> Result<usize, String> {
        Ok(0)
    }
    pub fn launch_antigravity_with_proxy(
        _manager_ls_path: Option<&std::path::Path>,
        _proxy_url: &str,
    ) -> Result<PathBuf, String> {
        Err("поддерживается только на Windows".into())
    }
    pub fn registry_antigravity_install_dirs() -> Vec<PathBuf> {
        Vec::new()
    }
}

pub use imp::*;
