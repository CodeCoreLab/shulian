//! 安装阶段（`--apply` 模式，对齐 C# ApplyUpdate）：
//! 等父进程退出 → 等旧更新器文件解锁 → 静默运行安装包 `/S /D=<目标目录>`（NSIS 约定）
//! → 成功后拉起新版本；失败则尝试重启原版本并写日志/失败提示。
//!
//! 本单元不依赖 Windows API 的可测部分（命令行构造、日志、退出码判断）全部纯逻辑；
//! 真正调用安装包进程的 `run_installer` 在 Windows/非 Windows 均走 `std::process::Command`。

use std::path::Path;
use std::time::{Duration, Instant};

/// NSIS 静默安装命令行：`/S /D=<target>`，**/D 必须是最后一个参数且不能带引号**。
pub fn installer_args(target: &str) -> Vec<String> {
    vec!["/S".to_string(), format!("/D={target}")]
}

/// 校验安装目录合法性：拒绝引号/CR/LF（会破坏命令行/路径语义）。
pub fn validate_install_dir(target: &str) -> Result<(), String> {
    if target.is_empty() || target.contains('"') || target.contains('\r') || target.contains('\n') {
        return Err("安装目录路径包含非法字符".into());
    }
    Ok(())
}

/// 等待某路径上的文件可被独占打开（旧更新器退出释放锁）；超时返回错误。
pub fn wait_file_unlocked(path: &Path, timeout: Duration, poll: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(path) {
            Ok(_) => return Ok(()),
            Err(_) if Instant::now() >= deadline => {
                return Err(format!("旧更新器文件仍被占用，无法安全覆盖: {}", path.display()));
            }
            Err(_) => std::thread::sleep(poll),
        }
    }
}

/// 启动静默安装并等待退出码；超时杀死。
pub fn run_installer(installer: &Path, target_dir: &Path, timeout: Duration) -> Result<(), String> {
    validate_install_dir(&target_dir.to_string_lossy())?;
    let target_s = target_dir.to_string_lossy().to_string();
    let mut cmd = std::process::Command::new(installer);
    cmd.arg("/S").current_dir(target_dir);
    // NSIS 硬约定：/D= 必须是最后一个参数且不能带引号。
    // 若用 .arg("/D=C:\\a b")，Rust std 会自动加引号导致 NSIS 忽略 /D 装到默认目录；
    // Windows 下用 raw_arg 原样拼接命令行，保证带空格路径也原样传给 NSIS。
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/D={target_s}"));
    }
    #[cfg(not(windows))]
    cmd.arg(format!("/D={target_s}"));
    let mut child = cmd.spawn().map_err(|e| format!("安装程序未启动: {e}"))?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("安装失败，退出码 {:?}。", status.code()));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    return Err("安装程序超时未结束。".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("等待安装程序失败: {e}")),
        }
    }
}

/// 启动更新器（拉起新版本）。
pub fn start_updater(target_dir: &Path, updater_name: &str) -> Result<(), String> {
    let exe = target_dir.join(updater_name);
    std::process::Command::new(&exe)
        .current_dir(target_dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("启动更新器失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsis_args_slash_d_last_without_quotes() {
        let a = installer_args(r"C:\Program Files\ShuLian");
        assert_eq!(a, vec!["/S".to_string(), r"/D=C:\Program Files\ShuLian".to_string()]);
        assert!(!a.last().unwrap().contains('"'));
    }

    #[test]
    fn install_dir_validation_rejects_quotes_and_newlines() {
        assert!(validate_install_dir(r"C:\Apps\ShuLian").is_ok());
        assert!(validate_install_dir("C:\\Apps\\\"Bad").is_err());
        assert!(validate_install_dir("C:\\Apps\nEvil").is_err());
        assert!(validate_install_dir("").is_err());
    }

    #[test]
    fn wait_file_unlocked_returns_immediately_for_free_file() {
        let mut p = std::env::temp_dir();
        p.push(format!("shulian-upd-unlock-{}.tmp", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        assert!(wait_file_unlocked(&p, Duration::from_millis(500), Duration::from_millis(50)).is_ok());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn wait_file_unlocked_times_out_for_missing_file() {
        let mut p = std::env::temp_dir();
        p.push("definitely-not-there-shulian.tmp");
        let _ = std::fs::remove_file(&p);
        let r = wait_file_unlocked(&p, Duration::from_millis(150), Duration::from_millis(30));
        assert!(r.is_err());
    }
}
