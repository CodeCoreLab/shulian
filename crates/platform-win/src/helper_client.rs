//! 提权 helper 客户端：用 `runas`（UAC 按次）拉起同目录的 `shulian-helper.exe`，
//! 通过请求/响应文件交换一行 JSON。
//!
//! 设计约束：
//! - helper 路径固定为「当前 exe 同目录的 shulian-helper.exe」，不接受外部路径
//! - 请求/响应文件建在 `%TEMP%\\shulian-helper\\` 下，文件名带进程 id + 序号 + 纳秒
//! - 用户取消 UAC（ERROR_CANCELLED=1223）→ 明确报错，不当作成功
//! - 只读状态查询**不走 helper**（`server_admin::status()` 直接读注册表/监听表，不触发 UAC）

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use shulian_core::platform::{LaunchError, LaunchResult, LocalServerAdmin, ServerStatus};
use shulian_core::server_ops::{HelperRequest, HelperResponse};

/// helper 可执行文件名（与安装包一致）。
pub const HELPER_EXE: &str = "shulian-helper.exe";

/// 解析同目录 helper 路径；不存在则报错（不静默降级）。
pub fn helper_path() -> LaunchResult<PathBuf> {
    let exe = std::env::current_exe()
        .map_err(|e| LaunchError(format!("无法定位当前 exe: {e}")))?;
    let dir = exe
        .parent()
        .ok_or_else(|| LaunchError("无法定位当前 exe 所在目录".into()))?;
    let p = dir.join(HELPER_EXE);
    if !p.exists() {
        return Err(LaunchError(format!(
            "找不到提权 helper：{}（应与主程序同目录）",
            p.display()
        )));
    }
    Ok(p)
}

fn temp_dir() -> PathBuf {
    std::env::temp_dir().join("shulian-helper")
}

static SEQ: AtomicU32 = AtomicU32::new(0);

/// 调 helper 执行一个白名单请求（会触发 UAC）。
pub fn call_helper(req: &HelperRequest) -> LaunchResult<HelperResponse> {
    let helper = helper_path()?;
    let dir = temp_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| LaunchError(format!("创建临时目录失败: {e}")))?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let unique = format!("{}-{seq}-{nanos}", std::process::id());
    let req_path = dir.join(format!("req-{unique}.json"));
    let out_path = dir.join(format!("out-{unique}.json"));
    let req_json = serde_json::to_string(req)
        .map_err(|e| LaunchError(format!("序列化请求失败: {e}")))?;
    std::fs::write(&req_path, &req_json)
        .map_err(|e| LaunchError(format!("写请求文件失败: {e}")))?;

    let params = format!(
        "--req \"{}\" --out \"{}\"",
        req_path.display(),
        out_path.display()
    );
    let run = runas_wait(&helper, &params, Duration::from_secs(180));
    // 请求文件先删（响应文件读完再删）
    let _ = std::fs::remove_file(&req_path);
    run?;

    let raw = std::fs::read_to_string(&out_path).map_err(|e| {
        let _ = std::fs::remove_file(&out_path);
        LaunchError(format!(
            "读取 helper 响应失败（可能被 UAC 取消或 helper 异常退出）: {e}"
        ))
    })?;
    let _ = std::fs::remove_file(&out_path);
    serde_json::from_str::<HelperResponse>(raw.trim())
        .map_err(|e| LaunchError(format!("helper 响应不是合法 JSON: {e}")))
}

#[cfg(windows)]
fn runas_wait(exe: &std::path::Path, params: &str, timeout: Duration) -> LaunchResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            // 1223 = 用户在 UAC 弹窗点了「否」
            if e.code().0 == ERROR_CANCELLED.0 as i32 {
                return Err(LaunchError("已取消管理员授权（UAC）".into()));
            }
            return Err(LaunchError(format!("启动提权 helper 失败（UAC 未通过）: {e}")));
        }
        if info.hProcess.is_invalid() {
            return Err(LaunchError("UAC 已通过但未取得 helper 进程句柄".into()));
        }
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let wait = WaitForSingleObject(info.hProcess, ms);
        if wait.0 != 0 {
            let _ = CloseHandle(info.hProcess);
            return Err(LaunchError("等待提权 helper 超时".into()));
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        if ok.is_err() {
            return Err(LaunchError("读取 helper 退出码失败".into()));
        }
        // helper 用非 0 退出码表示「协议/IO 级失败」；业务失败走响应文件 ok=false
        if code != 0 {
            return Err(LaunchError(format!("helper 异常退出（退出码 {code}）")));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn runas_wait(_exe: &std::path::Path, _params: &str, _timeout: Duration) -> LaunchResult<()> {
    Err(LaunchError("当前平台无提权 helper".into()))
}

/// Windows 的 `LocalServerAdmin` 实现：
/// - 只读操作（状态/监听）同进程直接读，不弹 UAC
/// - 写操作（开关/改端口）走 helper + UAC
pub struct WinServerAdmin;

impl WinServerAdmin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WinServerAdmin {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalServerAdmin for WinServerAdmin {
    fn status(&self) -> LaunchResult<ServerStatus> {
        // 只读：不触发 UAC
        Ok(crate::server_admin::status())
    }

    fn set_enabled(&self, enabled: bool) -> LaunchResult<()> {
        let resp = call_helper(&HelperRequest::SetRdpEnabled { enabled })?;
        resp_to_result(resp)
    }

    fn set_port(&self, port: u16) -> LaunchResult<()> {
        if port == 0 {
            return Err(LaunchError("端口范围必须在 1 到 65535 之间。".into()));
        }
        let resp = call_helper(&HelperRequest::SetRdpPort { port })?;
        resp_to_result(resp)
    }

    fn is_listening(&self, port: u16) -> LaunchResult<bool> {
        use shulian_core::server_ops::ServerOps;
        Ok(crate::server_admin::WinServerOps::new().is_listening(port))
    }
}

fn resp_to_result(resp: HelperResponse) -> LaunchResult<()> {
    if resp.ok {
        Ok(())
    } else {
        Err(LaunchError(
            resp.error.unwrap_or_else(|| "helper 返回失败".into()),
        ))
    }
}
