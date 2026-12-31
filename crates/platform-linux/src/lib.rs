//! platform-linux：Linux（麒麟 / UOS / Ubuntu）与 macOS 共用的非 Windows 平台层。
//!
//! - `protector()`：machine-id 派生的 L1$ 保护器（与 B′ 分支同密钥域，见 core::crypto::local_key）
//! - `XFreeRdpLauncher`：FreeRDP 客户端参数化拉起，**密码经 stdin 传入（/from:stdin），参数面零密码**；
//!   macOS 上优先用 Homebrew 的 `sdl-freerdp`（SDL3 原生窗口，不依赖 XQuartz），探测表见 `xfreerdp::BINARIES`
//! - `local.rs`：machine-id 读取
//!
//! 设计对齐 B′ 分支 `LinuxRdpBackend.cs`（BuildXfreerdpArgs），但用 Rust 重写且只保留
//! 跨 FreeRDP 2.x/3.x 稳定参数（`/v:` `/u:` `/f` `/window` `/w:` `/h:` `/cert:ignore`
//! `/sec:tls` `/clipboard` `/drive:` `/from:stdin`）。

pub mod local;
pub mod xfreerdp;
pub mod xrdp;

pub use xfreerdp::XFreeRdpLauncher;

use shulian_core::crypto::{AesLocalProtector, LocalProtector, PREFIX_LOCAL};

/// Linux 本机保护器：v2 = SHA256(user_secret || machine-id || 域串)，v1 = SHA256(machine-id || 域串) 作解密回退。
/// user_secret 为 0600 的用户级随机文件，补上 machine-id 全用户可读的缺口；老 L1$ 密文仍可解，下次保存自动升级 v2。
/// machine-id 缺失时返回明显不可用的保护器（不会回退到弱密钥）。
pub fn protector() -> Box<dyn LocalProtector + Send + Sync> {
    Box::new(AesLocalProtector::new(&local::user_secret().unwrap_or_default(), &local::machine_id_or_fallback(), PREFIX_LOCAL))
}

/// Linux 不往系统凭据存储写密码（xfreerdp 密码走 stdin），「修复凭证」返回 false = 无凭证被清理，
/// 不假报「已清理成功」。
pub fn clear_credential(_host: &str) -> bool {
    false
}
