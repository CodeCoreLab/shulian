//! StarCodeDevUpdater（Rust）——独立签名更新器。
//!
//! 用法：
//!   StarCodeDevUpdater.exe                常驻循环：每 update_seconds 检查一次；发现新版本 → 下载验签 → 静默安装 → 重启
//!   StarCodeDevUpdater.exe --check        只检查/下载/校验一次，不安装（CI / 诊断）
//!   StarCodeDevUpdater.exe --apply <installer> <targetDir> <parentPid>
//!                                         安装阶段（独立进程）：等父退出 → /S /D= 静默安装 → 拉起更新器
//!   StarCodeDevUpdater.exe --apply-now <installer> <targetDir>
//!                                         立即安装（不等父进程；测试用）
//!
//! 配置：exe 同目录 `update-config.json`（工具 ID / 仓库 / 资源前缀 / 当前版本 / Ed25519 公钥）。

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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = exe_dir();
    let code = run(&args, &dir);
    std::process::exit(code);
}

fn run(args: &[String], dir: &Path) -> i32 {
    // 安装阶段：不读配置（目标目录里旧配置可能已被替换），日志 tool_id 从目标目录配置恢复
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
    log.write(&format!("启动 {} v{}（目录 {}）", cfg.tool_name, cfg.version, dir.display()));

    let once = args.iter().any(|a| a == "--check");
    loop {
        if let Err(e) = check_once(&cfg, &log) {
            log.write(&format!("检查或下载更新失败：{e}"));
        }
        if once {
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

/// 检查一次：有更新 → 下载校验 → 启动安装阶段子进程并退出当前守护（若是常驻循环）。
fn check_once(cfg: &ToolConfig, log: &Log) -> Result<(), String> {
    let manifest = match latest(cfg).map_err(|e| e.to_string())? {
        Some(m) => m,
        None => {
            log.write("当前无可用新版本。");
            return Ok(());
        }
    };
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
    // 父进程等安装阶段 helper 读走 parent_pid 后退出即可
    std::thread::sleep(Duration::from_millis(300));
    let _ = child.try_wait();
    std::process::exit(0);
}

/// 安装阶段：等旧进程退出 → 等旧更新器文件解锁 → 静默安装 → 重启更新器；失败回滚提示。
fn do_apply(installer: &Path, target: &Path, parent_pid: Option<u32>) -> i32 {
    let target_s = target.to_string_lossy().to_string();
    if let Err(e) = validate_install_dir(&target_s) {
        eprintln!("{e}");
        return 1;
    }
    let tool_id = load_config(target).map(|c| c.tool_id).unwrap_or_else(|_| "unknown".into());
    let log = Log::init(&tool_id);

    // 等父进程退出（最多 60s）
    if let Some(pid) = parent_pid {
        if pid != 0 {
            wait_pid_exit(pid, Duration::from_secs(60));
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
