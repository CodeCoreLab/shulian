//! StarCodeDevUpdater（Rust）——独立签名更新器。
//!
//! 用法：
//!   StarCodeDevUpdater.exe                常驻循环：每 update_seconds 检查一次；发现新版本 → 下载验签 → 静默安装 → 重启
//!   StarCodeDevUpdater.exe --check        只拉清单并验签，不下载不安装；stdout 打一行
//!                                         `SHULIAN_UPDATE_CHECK {json}` 供 UI「检查更新」解析
//!   StarCodeDevUpdater.exe --apply <installer> <targetDir> <parentPid>
//!                                         安装阶段（独立进程）：等父退出 → 关闭业务进程 → /S /D= 静默安装 → 拉起更新器
//!   StarCodeDevUpdater.exe --apply-now <installer> <targetDir>
//!                                         立即安装（不等父进程；测试用）
//!   StarCodeDevUpdater.exe --once        只检查一次：有新版则下载验签并安装（供 UI「检查更新」/计划任务调用）
//!
//! 配置：exe 同目录 `update-config.json`（工具 ID / 仓库 / 资源前缀 / 当前版本 / Ed25519 公钥）。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use shulian_updater::apply::{run_installer, start_updater, validate_install_dir, wait_file_unlocked};
use shulian_updater::manifest::ToolConfig;
use shulian_updater::net::{download, latest};
use shulian_updater::{load_config, Log};

const UPDATER_EXE: &str = "StarCodeDevUpdater.exe";

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Windows 命名互斥句柄；持有到进程退出。非 Windows 返回占位。
struct InstanceGuard {
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// 获取 `Local\StarCodeDev.<tool_id>` 单实例互斥；已被占用返回 None。
#[cfg(windows)]
fn acquire_single_instance(tool_id: &str) -> Option<InstanceGuard> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let name = HSTRING::from(format!("Local\\StarCodeDev.{tool_id}"));
    unsafe {
        match CreateMutexW(None, true, &name) {
            Ok(h) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                    None
                } else {
                    Some(InstanceGuard { handle: h })
                }
            }
            Err(_) => Some(InstanceGuard { handle: windows::Win32::Foundation::HANDLE::default() }),
        }
    }
}

#[cfg(not(windows))]
fn acquire_single_instance(_tool_id: &str) -> Option<InstanceGuard> {
    Some(InstanceGuard {})
}

fn json_error(msg: &str) -> String {
    serde_json::json!({ "ok": false, "update_available": false, "error": msg }).to_string()
}

/// 把结果行写到 stdout。release 版是 windows 子系统（可能没有有效 stdout 句柄），
/// `println!` 写失败会 panic，这里改为忽略写入错误——调用方（服务端）始终用管道捕获。
fn emit_check_result(json: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(format!("SHULIAN_UPDATE_CHECK {json}\n").as_bytes());
    let _ = out.flush();
}

fn attach_parent_console_if_cli(args: &[String]) {
    #[cfg(windows)]
    {
        // CLI 诊断模式让从终端启动的用户看到 eprintln 输出；默认常驻模式保持纯后台不弹窗。
        if args.iter().any(|a| a == "--check" || a == "--apply" || a == "--apply-now") {
            unsafe {
                let _ = windows::Win32::System::Console::AttachConsole(
                    windows::Win32::System::Console::ATTACH_PARENT_PROCESS,
                );
            }
        }
    }
    #[cfg(not(windows))]
    let _ = args;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    attach_parent_console_if_cli(&args);
    let dir = exe_dir();
    let code = run(&args, &dir);
    std::process::exit(code);
}

fn run(args: &[String], dir: &Path) -> i32 {
    // 安装阶段：不读自身所在目录配置（target 目录里的配置才是当前安装的），日志 tool_id 从目标目录配置恢复
    if args.len() >= 4 && args[0] == "--apply" {
        let installer = PathBuf::from(&args[1]);
        let target = PathBuf::from(&args[2]);
        let parent_pid: u32 = args[3].parse().unwrap_or(0);
        return do_apply(&installer, &target, Some(parent_pid));
    }
    if args.len() >= 3 && args[0] == "--apply-now" {
        let installer = PathBuf::from(&args[1]);
        let target = PathBuf::from(&args[2]);
        return do_apply(&installer, &target, None);
    }

    let cfg = match load_config(dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("配置错误: {e}");
            return 1;
        }
    };
    let log = Log::init(&cfg.tool_id);
    let once = args.iter().any(|a| a == "--check" || a == "--once");
    // 单实例（非 --check）：第二个实例直接退出，防重复轮询/重复拉起业务进程。
    // --once 同样受互斥约束：UI 连点会拉起多个 --once，可能并发关进程/装包。
    let _instance_guard = if args.iter().any(|a| a == "--check") {
        None
    } else {
        match acquire_single_instance(&cfg.tool_id) {
            Some(g) => Some(g),
            None => {
                log.write("已有更新器实例在运行，本次退出。");
                return 0;
            }
        }
    };
    log.write(&format!("启动 {} v{}（目录 {}）", cfg.tool_name, cfg.version, dir.display()));

    // 对齐原版 launch_on_start：更新器常驻时同步负责拉起主程序（传 cfg.arguments；调用方带 --silent 时透传 --silent）。
    // --check 为纯诊断：只查/下载/验签，不启动也不关闭业务进程。
    if !once {
        let mut cfg_for_launch = cfg.clone();
        if args.iter().any(|a| a == "--silent") && !cfg_for_launch.arguments.iter().any(|a| a == "--silent") {
            cfg_for_launch.arguments.push("--silent".to_string());
        }
        match shulian_updater::proc::launch_app(&cfg_for_launch, dir) {
            Ok(Some(child)) => log.write(&format!("已拉起 {}（PID {}）", cfg.executable, child.id())),
            Ok(None) => {}
            Err(e) => log.write(&format!("拉起业务程序失败：{e}")),
        }
    }

    let mut triggered_install = false;
    let check_only = args.iter().any(|a| a == "--check");
    loop {
        match check_once(&cfg, &log, !check_only) {
            Ok(true) => {
                triggered_install = true;
            }
            Ok(false) => {}
            Err(e) => {
                log.write(&format!("检查或下载更新失败：{e}"));
                if check_only {
                    // 供 UI「检查更新」解析：一行 JSON 到 stdout（AttachConsole 已接回终端/管道）
                    emit_check_result(&json_error(&e.to_string()));
                    return 2;
                }
            }
        }
        if check_only {
            // 已由 check_once 输出 SHULIAN_UPDATE_CHECK 结果行；检查模式到此结束
            return 0;
        }
        if once {
            // --once 触发安装后同样要关业务进程再退出；--check 纯诊断直接退出
            if triggered_install {
                let n = shulian_updater::proc::close_app(&cfg, dir);
                log.write(&format!("已关闭 {n} 个业务进程，等待安装阶段完成"));
            }
            return 0;
        }
        if triggered_install {
            // 安装阶段 helper 已起：先关闭本目录业务进程（shulian.exe 关窗只进托盘，不关会占用 exe 导致覆盖失败），
            // 再退出守护自身，让 helper 能覆盖 StarCodeDevUpdater.exe。
            let n = shulian_updater::proc::close_app(&cfg, dir);
            log.write(&format!("更新安装前已关闭 {n} 个业务进程，更新守护退出"));
            return 0;
        }
        let secs = std::env::var("STARCODEDEV_UPDATE_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v >= 2)
            .unwrap_or_else(|| cfg.update_seconds.max(60));
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// 检查一次：有更新 → 下载校验 → 启动安装阶段子进程；返回 Ok(true) 表示已触发安装。
fn check_once(cfg: &ToolConfig, log: &Log, allow_install: bool) -> Result<bool, String> {
    let manifest = match latest(cfg).map_err(|e| e.to_string())? {
        Some(m) => m,
        None => {
            log.write("当前无可用新版本。");
            if !allow_install {
                emit_check_result(
                    &serde_json::json!({ "ok": true, "update_available": false, "version": cfg.version }).to_string(),
                );
            }
            return Ok(false);
        }
    };
    if !allow_install {
        // --check：只拉清单并验签，不下载安装包、不安装、不关业务进程；输出机器可读结果
        log.write(&format!("发现新版本 v{}（仅检查，不安装）。", manifest.version));
        emit_check_result(
            &serde_json::json!({
                "ok": true, "update_available": true,
                "version": manifest.version, "size": manifest.size, "asset": manifest.asset,
            })
            .to_string(),
        );
        return Ok(false);
    }
    log.write(&format!("发现新版本 v{}，开始静默下载。", manifest.version));
    let tmp_dir = std::env::temp_dir().join(format!("shulian-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建临时目录失败: {e}"))?;
    let dest = tmp_dir.join(&manifest.asset);
    download(cfg, &manifest, &dest, Duration::from_secs(30 * 60)).map_err(|e| e.to_string())?;
    log.write(&format!(
        "已下载并通过签名与哈希验证 v{}（{} 字节）。启动安装阶段。",
        manifest.version, manifest.size
    ));
    // 复制自身到临时目录作为安装阶段 helper（避免覆盖正在运行的自身）
    let helper = tmp_dir.join(UPDATER_EXE);
    let me = std::env::current_exe().map_err(|e| format!("定位自身失败: {e}"))?;
    std::fs::copy(&me, &helper).map_err(|e| format!("复制安装阶段程序失败: {e}"))?;
    let target = exe_dir();
    let parent_pid = std::process::id();
    let mut child = std::process::Command::new(&helper)
        .arg("--apply")
        .arg(&dest)
        .arg(&target)
        .arg(parent_pid.to_string())
        .current_dir(&tmp_dir)
        .spawn()
        .map_err(|e| format!("启动安装阶段失败: {e}"))?;
    std::thread::sleep(Duration::from_millis(300));
    let _ = child.try_wait();
    Ok(true)
}

/// 安装阶段：等旧更新器退出 → 关闭业务进程 → 等旧更新器文件解锁 → 静默安装 → 重启更新器。
fn do_apply(installer: &Path, target: &Path, parent_pid: Option<u32>) -> i32 {
    let target_s = target.to_string_lossy().to_string();
    if let Err(e) = validate_install_dir(&target_s) {
        eprintln!("{e}");
        return 1;
    }
    let cfg_opt = load_config(target).ok();
    let tool_id = cfg_opt.as_ref().map(|c| c.tool_id.clone()).unwrap_or_else(|| "unknown".into());
    let log = Log::init(&tool_id);

    // 等父更新器退出（最多 60s）
    if let Some(pid) = parent_pid {
        if pid != 0 {
            wait_pid_exit(pid, Duration::from_secs(60));
        }
    }
    // 先关闭业务程序（shulian.exe 默认关窗只进托盘，不主动关会因 exe 占用导致覆盖失败）
    if let Some(cfg) = &cfg_opt {
        let n = shulian_updater::proc::close_app(cfg, target);
        if n > 0 {
            log.write(&format!("安装前关闭 {n} 个业务进程"));
        }
    }
    let legacy = target.join(UPDATER_EXE);
    if legacy.exists() {
        if let Err(e) = wait_file_unlocked(&legacy, Duration::from_secs(30), Duration::from_millis(150)) {
            log.write(&e);
            return 1;
        }
    }
    log.write(&format!("开始静默安装：{} → {}", installer.display(), target.display()));
    match run_installer(installer, target, Duration::from_secs(30 * 60)) {
        Ok(()) => {
            log.write("安装完成，启动更新器。");
            let _ = start_updater(target, UPDATER_EXE);
            0
        }
        Err(e) => {
            log.write(&format!("安装失败，尝试恢复原版本：{e}"));
            let _ = start_updater(target, UPDATER_EXE);
            1
        }
    }
}

/// 轮询等待 PID 退出（Windows 用 OpenProcess + WaitForSingleObject；其他平台尝试 /proc）。
#[cfg(windows)]
fn wait_pid_exit(pid: u32, timeout: Duration) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let _ = WaitForSingleObject(h, ms);
            let _ = CloseHandle(h);
        }
    }
}

#[cfg(not(windows))]
fn wait_pid_exit(pid: u32, timeout: Duration) {
    let start = std::time::Instant::now();
    let p = format!("/proc/{pid}");
    while start.elapsed() < timeout {
        if !Path::new(&p).exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
