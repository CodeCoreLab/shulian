//! 平台能力抽象：
//! - `RdpLauncher`：RDP 客户端拉起（Windows=mstsc / Linux=xfreerdp）
//! - `LocalServerAdmin`：本机「远程桌面服务」管理（改注册表/netsh/查监听），需提权
//!
//! 具体实现在 platform-win / platform-linux crate；本 crate 只定义接口与数据形状。
//! 铁律：传入的密码只用于凭据存储，绝不进入进程命令行（见 RdpOptions 注释）。

use crate::rdp::RdpOptions;
use serde::{Deserialize, Serialize};

type CleanerFn = fn(&str) -> bool;
/// 免 unsafe：函数指针是 Copy 且 Send，Mutex 包一层即可读可换。
static CREDENTIAL_CLEANER: std::sync::Mutex<Option<CleanerFn>> = std::sync::Mutex::new(None);

/// 清理某主机写入系统凭据存储的旧凭据（原版「修复凭证」：下次连接重新写入）。
/// 平台实现由 `platform-*` 在启动装配时通过 [`install_credential_cleaner`] 注册一次。
pub fn clear_os_credential(host: &str) -> bool {
    let f = CREDENTIAL_CLEANER.lock().map(|g| *g).unwrap_or(None);
    match f {
        Some(cleaner) => cleaner(host),
        None => false,
    }
}

/// 由平台层注册凭据清理实现（幂等；重复调用替换旧值）。
pub fn install_credential_cleaner(f: CleanerFn) {
    if let Ok(mut g) = CREDENTIAL_CLEANER.lock() {
        *g = Some(f);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchError(pub String);

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LaunchError {}

pub type LaunchResult<T> = std::result::Result<T, LaunchError>;

/// 拉起一个 RDP 会话。实现方必须：
/// 1. 把 `<host>` 的凭据写入系统凭据存储（绝不进命令行）；
/// 2. 生成 .rdp（Win）或参数数组（Linux）后启动客户端进程；
/// 3. 返回后由调用方做延迟清理（删临时 .rdp、清凭据）。
pub trait RdpLauncher: Send + Sync {
    fn launch(&self, opt: &RdpOptions) -> LaunchResult<()>;
}

/// 占位实现：未接入平台层时返回明确错误，不假装成功。
pub struct UnavailableLauncher;

impl RdpLauncher for UnavailableLauncher {
    fn launch(&self, _opt: &RdpOptions) -> LaunchResult<()> {
        Err(LaunchError("当前平台未接入 RDP 后端（platform-* 未注册）".into()))
    }
}

/// 本机远程桌面服务的当前状态（对齐现版 RdpServerService）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatus {
    /// 是否允许远程连接（fDenyTSConnections == 0）。
    pub enabled: bool,
    /// 当前 RDP 端口（PortNumber；缺失按 3389）。
    pub port: u16,
    /// 该端口当前是否在监听。
    pub listening: bool,
    /// 当前进程是否已具备管理员权限（供 UI 提示是否需要 UAC）。
    pub elevated: bool,
}

/// 本机远程桌面服务管理操作。
///
/// 现实现在 Windows 上是**独立提权进程 shulian-helper**（主程序非管理员权限）：
/// 通过 runas 拉起 helper、请求写入临时文件、helper 结果写回文件，主程序读回。
/// 不实现为「同进程调用注册表 API」，因为主程序是普通权限，改不了 HKLM。
pub trait LocalServerAdmin: Send + Sync {
    /// 读取当前状态（Win：读注册表 + 查监听；Linux：读 xrdp 配置/端口）。
    fn status(&self) -> LaunchResult<ServerStatus>;
    /// 启用/禁用远程桌面。
    fn set_enabled(&self, enabled: bool) -> LaunchResult<()>;
    /// 修改远程桌面端口（事务式：先放行新端口→改端口→删旧规则）。
    fn set_port(&self, port: u16) -> LaunchResult<()>;
    /// 查询某端口是否在监听。
    fn is_listening(&self, port: u16) -> LaunchResult<bool>;
}

/// 占位实现：未接入平台层时返回明确错误。
pub struct UnavailableServerAdmin;

impl LocalServerAdmin for UnavailableServerAdmin {
    fn status(&self) -> LaunchResult<ServerStatus> {
        Err(LaunchError("当前平台未接入本机远程桌面管理（platform-* 未注册）".into()))
    }
    fn set_enabled(&self, _enabled: bool) -> LaunchResult<()> {
        Err(LaunchError("当前平台未接入本机远程桌面管理（platform-* 未注册）".into()))
    }
    fn set_port(&self, _port: u16) -> LaunchResult<()> {
        Err(LaunchError("当前平台未接入本机远程桌面管理（platform-* 未注册）".into()))
    }
    fn is_listening(&self, _port: u16) -> LaunchResult<bool> {
        Err(LaunchError("当前平台未接入本机远程桌面管理（platform-* 未注册）".into()))
    }
}

/// 查询本机 TCP 监听端口（不依赖平台 API：读系统表，Bedrock 级逻辑，测试可替换）。
/// Windows 用 `GetTcpTable2`? 此处保持核心不引平台 API：调用方（platform-*）自行实现。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    /// 防火墙规则名前缀（现版 `RemoteDesktopPlus-RDP-`）。
    pub rule_prefix: String,
    pub port: u16,
}
