//! Linux xfreerdp 拉起器（对齐 B′ 分支 LinuxRdpLauncher 的契约）。
//!
//! 安全契约（与 Windows mstsc 后端一致）：**密码绝不进进程命令行**。
//! xfreerdp 2.2+ / 3.x 支持 `/from:stdin`：从 stdin 读一行作为密码。
//!
//! 参数表只取 2.x/3.x 稳定项（不碰 `/kbd`、`/multimedia` 这类两代有差异的开关）：
//! `/v:<host>:<port>` `/u:<user>` `/f|/window` `/w:` `/h:` `/cert:ignore` `/sec:tls`
//! `/clipboard` `/drive:` `/admin` `/from:stdin`。

use std::io::Write;
use std::process::{Command, Stdio};

use shulian_core::platform::{LaunchError, LaunchResult, RdpLauncher};
use shulian_core::rdp::RdpOptions;

/// 构造 xfreerdp 参数（纯函数，便于单测断言「参数面零密码」）。
pub fn build_args(opt: &RdpOptions) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    args.push(format!("/v:{}:{}", opt.host, opt.port));
    args.push(format!("/u:{}", opt.user_name));
    let has_size = matches!((opt.width, opt.height), (Some(w), Some(h)) if w > 0 && h > 0);
    if has_size {
        args.push("/window".into());
        args.push(format!("/w:{}", opt.width.unwrap()));
        args.push(format!("/h:{}", opt.height.unwrap()));
    } else {
        args.push("/f".into());
    }
    // 证书策略：默认 /cert:ignore（自签证书是内网常态）；设置打开后改 /cert:tofu——
    // 首次连接记住指纹，之后指纹变化即拒绝，可挡住中间人。不再无条件忽略。
    if opt.verify_server_cert {
        args.push("/cert:tofu".into());
    } else {
        args.push("/cert:ignore".into());
    }
    args.push("/sec:tls".into());
    // 颜色深度与多显示器在 FreeRDP 2.x/3.x 参数一致，映射自全局高级设置；
    // 不映射 /sound、/printer：部分 Linux 桌面缺 PulseAudio/cups 时会导致会话初始化失败。
    args.push(format!("/bpp:{}", opt.advanced.color_depth));
    if opt.advanced.use_multi_mon {
        args.push("/multimon".into());
    }
    if opt.redirect_clipboard {
        args.push("/clipboard".into());
    }
    if opt.force_console {
        args.push("/admin".into());
    }
    if opt.redirect_local_drive {
        // Linux 端只有「绝对路径」才有意义；Windows 盘符规格（D:\;\ / *）在 Linux 无对应物，直接忽略
        let spec = opt.local_drive_letter.trim();
        if spec.starts_with('/') {
            args.push(format!("/drive:local,{spec}"));
        }
    }
    if !opt.secret.is_empty() {
        args.push("/from:stdin".into());
    }
    args
}

/// 依次尝试的二进制（按平台分组，顺序即优先级）。
///
/// macOS：Homebrew `freerdp` 同时装 `sdl-freerdp`（SDL3 原生窗口，**不依赖 XQuartz**）与
/// `xfreerdp`（X11，须另装 XQuartz），优先前者。GUI 应用（.app 包）启动时 `PATH` 只有
/// `/usr/bin:/bin:/usr/sbin:/sbin`，不含 Homebrew 前缀，所以必须把绝对路径列进来——
/// 这正是 macOS 上此前报「platform-* 未注册」的根因（`Command::new("xfreerdp")` 找不到）。
/// Apple 芯片前缀 `/opt/homebrew/bin`，Intel 前缀 `/usr/local/bin`。
#[cfg(target_os = "macos")]
const BINARIES: &[&str] = &[
    "sdl-freerdp",
    "/opt/homebrew/bin/sdl-freerdp",
    "/usr/local/bin/sdl-freerdp",
    "xfreerdp",
    "/opt/homebrew/bin/xfreerdp",
    "/usr/local/bin/xfreerdp",
];

/// Linux：FreeRDP 2.x 叫 xfreerdp，3.x 在部分发行版叫 xfreerdp3；Homebrew 路径不适用。
#[cfg(not(target_os = "macos"))]
const BINARIES: &[&str] = &["xfreerdp", "/usr/bin/xfreerdp", "xfreerdp3"];

fn find_binary() -> Option<&'static str> {
    for b in BINARIES {
        let ok = Command::new(b)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(b);
        }
    }
    None
}

/// 未找到任何可用二进制时的安装提示（按平台给准确命令）。
#[cfg(target_os = "macos")]
pub const MISSING_HINT: &str =
    "未找到 FreeRDP 客户端（请执行 brew install freerdp；Homebrew 未安装时先执行 brew 官网安装脚本）";
#[cfg(not(target_os = "macos"))]
pub const MISSING_HINT: &str = "未找到 xfreerdp（请安装 freerdp2-x11 或 freerdp3-x11）";

pub struct XFreeRdpLauncher {
    binary: &'static str,
}

impl XFreeRdpLauncher {
    /// 探测本机 FreeRDP 客户端；找不到返回带安装提示的明确错误（`MISSING_HINT`）。
    pub fn new() -> LaunchResult<Self> {
        match find_binary() {
            Some(b) => Ok(Self { binary: b }),
            None => Err(LaunchError(MISSING_HINT.into())),
        }
    }

    /// 测试/注入用：指定二进制路径，不探测。
    pub fn with_binary(binary: &'static str) -> Self {
        Self { binary }
    }
}

impl RdpLauncher for XFreeRdpLauncher {
    fn launch(&self, opt: &RdpOptions) -> LaunchResult<()> {
        let args = build_args(opt);
        let mut cmd = Command::new(self.binary);
        cmd.args(&args)
            .stdin(if opt.secret.is_empty() { Stdio::null() } else { Stdio::piped() })
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| LaunchError(format!("启动 {} 失败: {e}", self.binary)))?;
        if !opt.secret.is_empty() {
            if let Some(mut stdin) = child.stdin.take() {
                // xfreerdp 的 /from:stdin 读一行
                let _ = writeln!(stdin, "{}", opt.secret);
                let _ = stdin.flush();
                // stdin 随 drop 关闭 → xfreerdp 读到 EOF 后继续连接
            }
        }
        // 异步回收子进程：直接 drop(Child) 在 Linux 上会留下 zombie（每连一次留一个僵尸进程）。
        // 用独立线程 wait 到会话关闭为止，既不阻塞 HTTP 请求返回，又能回收退出状态。
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(secret: &str) -> RdpOptions {
        RdpOptions {
            host: "10.9.9.9".into(),
            port: 3389,
            user_name: "Administrator".into(),
            secret: secret.into(),
            width: Some(1280),
            height: Some(720),
            redirect_local_drive: false,
            local_drive_letter: String::new(),
            force_console: false,
            verify_server_cert: false,
            redirect_clipboard: true,
            advanced: shulian_core::rdp::AdvancedOptions::default(),
        }
    }

    #[test]
    fn args_never_contain_secret() {
        let o = opts("VerySecret!23");
        let args = build_args(&o);
        assert!(
            args.iter().all(|a| !a.contains("VerySecret!23")),
            "密码绝不能出现在命令行参数里: {args:?}"
        );
        assert!(args.iter().any(|a| a == "/from:stdin"));
    }

    #[test]
    fn no_secret_means_no_stdin_flag() {
        let args = build_args(&opts(""));
        assert!(!args.iter().any(|a| a == "/from:stdin"));
    }

    #[test]
    fn basic_args_and_window_size() {
        let args = build_args(&opts("x"));
        assert!(args.contains(&"/v:10.9.9.9:3389".to_string()));
        assert!(args.contains(&"/u:Administrator".to_string()));
        assert!(args.contains(&"/w:1280".to_string()));
        assert!(args.contains(&"/h:720".to_string()));
        assert!(args.contains(&"/clipboard".to_string()));
        assert!(args.contains(&"/cert:ignore".to_string()));
    }

    #[test]
    fn tofu_when_verify_cert_on() {
        let mut o = opts("x");
        o.verify_server_cert = true;
        let args = build_args(&o);
        assert!(args.contains(&"/cert:tofu".to_string()));
        assert!(!args.contains(&"/cert:ignore".to_string()));
    }

    #[test]
    fn fullscreen_when_no_size() {
        let mut o = opts("x");
        o.width = None;
        o.height = None;
        let args = build_args(&o);
        assert!(args.iter().any(|a| a == "/f"));
        assert!(!args.iter().any(|a| a.starts_with("/w:")));
    }

    #[test]
    fn windows_drive_spec_is_ignored_on_linux() {
        let mut o = opts("x");
        o.redirect_local_drive = true;
        o.local_drive_letter = r"D:\;".into();
        assert!(!build_args(&o).iter().any(|a| a.starts_with("/drive:")));
        o.local_drive_letter = "/home/user".into();
        assert!(build_args(&o).iter().any(|a| a == "/drive:local,/home/user"));
    }

    #[test]
    fn bpp_and_multimon_map_from_advanced() {
        let mut o = opts("x");
        assert!(build_args(&o).contains(&"/bpp:32".to_string()));
        assert!(!build_args(&o).contains(&"/multimon".to_string()));
        o.advanced.color_depth = 16;
        o.advanced.use_multi_mon = true;
        let a = build_args(&o);
        assert!(a.contains(&"/bpp:16".to_string()));
        assert!(a.contains(&"/multimon".to_string()));
    }

    #[test]
    fn console_flag_maps_to_admin() {
        let mut o = opts("x");
        o.force_console = true;
        assert!(build_args(&o).iter().any(|a| a == "/admin"));
    }
}
