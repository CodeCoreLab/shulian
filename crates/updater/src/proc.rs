//! 业务进程生命周期管理（对齐原版 `AppProcess`）：
//! - `launch_app`：`launch_on_start=true` 时按 `executable` + `arguments` 拉起业务程序；
//! - `close_app`：升级覆盖前，先礼后兵关闭「安装目录内」的同名业务进程
//!   （先发 WM_CLOSE 让 GUI 正常退出，6s 未退再 TerminateProcess；其它目录的同名进程不动）。

use std::path::Path;
use std::process::Child;

use crate::manifest::ToolConfig;

/// 进程名匹配（去扩展名、忽略大小写）：`executable` + `processes` 列表。
/// 纯逻辑，便于单测（Windows 进程枚举只负责取名字后调用它）。
pub fn process_name_matches(cfg: &ToolConfig, exe_file_name: &str) -> bool {
    let want: Vec<String> = std::iter::once(cfg.executable.as_str())
        .chain(cfg.processes.iter().map(|s| s.as_str()))
        .filter_map(file_stem)
        .collect();
    match file_stem(exe_file_name) {
        Some(name) => want.iter().any(|w| w.eq_ignore_ascii_case(&name)),
        None => false,
    }
}

fn file_stem(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next()?.trim();
    if base.is_empty() {
        return None;
    }
    let stem = match base.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => base,
    };
    Some(stem.to_string())
}

/// 启动业务程序（`launch_on_start=false` 时返回 Ok(None)）。
pub fn launch_app(cfg: &ToolConfig, dir: &Path) -> Result<Option<Child>, String> {
    if !cfg.launch_on_start {
        return Ok(None);
    }
    let exe = dir.join(&cfg.executable);
    if !exe.is_file() {
        return Err(format!("找不到程序：{}", exe.display()));
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&cfg.arguments).current_dir(dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW：控制台型程序后台启动不弹黑窗，GUI 程序忽略
    }
    let child = cmd.spawn().map_err(|e| format!("程序未能启动: {e}"))?;
    Ok(Some(child))
}

/// 判断某个目标 exe 路径是否在安装目录内（大小写不敏感、按目录前缀，防误杀别处同名进程）。
pub fn path_under_dir(install_dir: &Path, exe_path: &str) -> bool {
    let dir = install_dir.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let p = exe_path.replace('/', "\\").to_ascii_lowercase();
    let dir = dir.trim_end_matches('\\').to_string();
    !dir.is_empty() && p.starts_with(&(dir + "\\"))
}

/// 关闭安装目录内的业务进程：先 WM_CLOSE，宽限 6 秒后对残留进程强杀。
/// 返回被处理（至少匹配到）的进程数。
pub fn close_app(cfg: &ToolConfig, dir: &Path) -> usize {
    imp::close(cfg, dir)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::time::{Duration, Instant};
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, WAIT_OBJECT_0};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    struct Target {
        pid: u32,
        handle: HANDLE,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
        let pid = lparam.0 as u32;
        let mut owner = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut owner));
        if owner == pid {
            let _ = PostMessageW(
                Some(hwnd),
                WM_CLOSE,
                windows::Win32::Foundation::WPARAM(0),
                windows::Win32::Foundation::LPARAM(0),
            );
        }
        windows::core::BOOL(1)
    }

    pub fn close(cfg: &ToolConfig, dir: &Path) -> usize {
        let mut targets: Vec<Target> = Vec::new();
        unsafe {
            let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                Ok(h) => h,
                Err(_) => return 0,
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let end = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                    let pid = entry.th32ProcessID;
                    if !name.is_empty() && pid != std::process::id() && process_name_matches(cfg, &name) {
                        // 先只要查询权限拿路径（低权限也能查），确认在安装目录内再要终止权限
                        if let Ok(hq) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                            let mut buf = [0u16; 32768];
                            let mut len = buf.len() as u32;
                            let in_dir = QueryFullProcessImageNameW(hq, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
                                .is_ok()
                                && path_under_dir(dir, &String::from_utf16_lossy(&buf[..len as usize]));
                            let _ = CloseHandle(hq);
                            if in_dir {
                                if let Ok(h) = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid) {
                                    targets.push(Target { pid, handle: h });
                                }
                            }
                        }
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        if targets.is_empty() {
            return 0;
        }
        // 1) 礼貌关闭：向目标进程的所有顶层窗口投递 WM_CLOSE
        for t in &targets {
            unsafe {
                let _ = EnumWindows(Some(enum_proc), LPARAM(t.pid as isize));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let alive = targets.iter().any(|t| unsafe { WaitForSingleObject(t.handle, 0) } != WAIT_OBJECT_0);
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        // 2) 强杀残留（关窗只进托盘的进程）
        for t in &targets {
            unsafe {
                if WaitForSingleObject(t.handle, 0) != WAIT_OBJECT_0 {
                    let _ = TerminateProcess(t.handle, 1);
                    let _ = WaitForSingleObject(t.handle, 5000);
                }
                let _ = CloseHandle(t.handle);
            }
        }
        targets.len()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn close(_cfg: &ToolConfig, _dir: &Path) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ToolConfig {
        ToolConfig {
            tool_id: "shulian".into(),
            tool_name: "Tolink".into(),
            version: "1.0.0".into(),
            repository: "CodeCoreLab/tolink".into(),
            asset_prefix: "shulian".into(),
            executable: "shulian.exe".into(),
            arguments: vec![],
            processes: vec!["shulian-server.exe".into()],
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            update_seconds: 1800,
            release_tag: None,
            launch_on_start: true,
            mirrors: None,
        }
    }

    #[test]
    fn process_name_matches_ignores_case_and_dirs() {
        let c = cfg();
        assert!(process_name_matches(&c, "shulian.exe"));
        assert!(process_name_matches(&c, "SHULIAN.EXE"));
        assert!(process_name_matches(&c, "shulian-server.exe"));
        assert!(!process_name_matches(&c, "shulian-helper.exe"));
        assert!(!process_name_matches(&c, "other.exe"));
        assert!(!process_name_matches(&c, ""));
        let mut c2 = c.clone();
        c2.executable = "Tolink.exe".into();
        assert!(process_name_matches(&c2, "Tolink.exe"));
    }

    #[test]
    fn path_under_dir_rejects_prefix_tricks_and_other_dirs() {
        let dir = Path::new(r"C:\Apps\Tolink");
        assert!(path_under_dir(dir, r"C:\Apps\Tolink\shulian.exe"));
        assert!(path_under_dir(dir, r"c:\apps\tolink\sub\shulian.exe"));
        assert!(path_under_dir(dir, r"C:/Apps/Tolink/shulian.exe"));
        assert!(!path_under_dir(dir, r"C:\Apps\Tolink2\shulian.exe"));
        assert!(!path_under_dir(dir, r"D:\Apps\Tolink\shulian.exe"));
    }

    #[test]
    fn launch_app_respects_flag_and_reports_missing_exe() {
        let mut c = cfg();
        // 用一定不存在的专用子目录，避免误撞上系统临时目录里恰好同名的 exe
        let dir = std::env::temp_dir().join(format!("shulian-upd-proc-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        c.launch_on_start = false;
        assert!(launch_app(&c, &dir).unwrap().is_none(), "launch_on_start=false 不启动");
        c.launch_on_start = true;
        let err = launch_app(&c, &dir).expect_err("缺少可执行文件必须报错");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(err.contains("找不到程序"), "{err}");
    }
}
