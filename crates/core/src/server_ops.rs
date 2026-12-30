//! 本机远程桌面服务管理的协议层（平台无关）：
//! - `ServerOps`：平台原语（读写注册表 / netsh 防火墙 / 查监听 / 是否管理员）
//! - `change_port`：事务式改端口（先放行新端口 → 再改注册表 → 最后删旧规则；任一步失败回滚）
//! - helper 请求/响应形状 + `dispatch`（**白名单 4 个 op**，未知名一律拒绝）
//!
//! 行为对齐现版 `RdpServerService`：默认端口 3389、规则前缀 `RemoteDesktopPlus-RDP-`。

use crate::platform::ServerStatus;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const DEFAULT_PORT: u16 = 3389;
pub const FIREWALL_RULE_PREFIX: &str = "RemoteDesktopPlus-RDP-";

/// 平台原语。真实实现在 platform-win；测试用 `MockOps`。
pub trait ServerOps {
    fn current_port(&self) -> u16;
    fn read_enabled(&self) -> bool;
    fn write_enabled(&self, enabled: bool) -> Result<(), String>;
    fn write_port(&self, port: u16) -> Result<(), String>;
    /// 为端口建立入站放行规则（幂等：先删同名再新增）。返回是否成功。
    fn add_rule(&self, port: u16) -> bool;
    /// 删除指定端口规则（规则不存在也算成功）。
    fn remove_rule(&self, port: u16) -> bool;
    /// 删除前缀下除 keep 之外的所有规则。
    fn remove_rules_except(&self, keep: u16);
    fn is_listening(&self, port: u16) -> bool;
    fn is_elevated(&self) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerOpError {
    InvalidPort,
    NotElevated,
    Firewall(String),
    Registry(String),
}

impl fmt::Display for ServerOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerOpError::InvalidPort => write!(f, "端口范围必须在 1 到 65535 之间。"),
            ServerOpError::NotElevated => write!(f, "需要管理员权限（请通过 helper 提权执行）。"),
            ServerOpError::Firewall(m) => write!(f, "{m}"),
            ServerOpError::Registry(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ServerOpError {}

pub type OpResult<T> = Result<T, ServerOpError>;

/// 当前状态快照。
pub fn status<S: ServerOps>(ops: &S) -> ServerStatus {
    let port = ops.current_port();
    ServerStatus {
        enabled: ops.read_enabled(),
        port,
        listening: ops.is_listening(port),
        elevated: ops.is_elevated(),
    }
}

/// 启用/禁用远程桌面。
pub fn set_enabled<S: ServerOps>(ops: &S, enabled: bool) -> OpResult<()> {
    if !ops.is_elevated() {
        return Err(ServerOpError::NotElevated);
    }
    ops.write_enabled(enabled).map_err(ServerOpError::Registry)
}

/// 事务式改端口（逐字对齐现版 SetPort 的步骤与顺序）：
/// 1. 放行新端口；失败则不动注册表（旧端口不变）
/// 2. 改注册表；失败则删新规则回滚
/// 3. 清理其余旧规则（含旧端口）
///
/// 端口未变时：只确保规则存在并清理多余规则，不重复写注册表。
pub fn change_port<S: ServerOps>(ops: &S, port: u16) -> OpResult<()> {
    if port == 0 {
        return Err(ServerOpError::InvalidPort);
    }
    if !ops.is_elevated() {
        return Err(ServerOpError::NotElevated);
    }
    let current = ops.current_port();
    if current == port {
        if !ops.add_rule(port) {
            return Err(ServerOpError::Firewall(
                "防火墙规则创建失败，端口未做变更。请确认以管理员身份运行且 Windows 防火墙服务可用。"
                    .into(),
            ));
        }
        ops.remove_rules_except(port);
        return Ok(());
    }
    if !ops.add_rule(port) {
        return Err(ServerOpError::Firewall(format!(
            "新端口 {port} 的防火墙规则创建失败，已放弃端口变更（仍为 {current}）。请确认以管理员身份运行且 Windows 防火墙服务可用。"
        )));
    }
    if let Err(e) = ops.write_port(port) {
        ops.remove_rule(port);
        return Err(ServerOpError::Registry(format!(
            "写入端口注册表失败，已回滚防火墙规则，端口仍为 {current}。原因：{e}"
        )));
    }
    ops.remove_rules_except(port);
    ops.remove_rule(current);
    Ok(())
}

// ---------- helper 协议（白名单 4 个 op）----------

/// 完整 5 个 op（4 个业务 op + 1 个只读权限探测）：未列出的任何 op 都解析失败。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum HelperRequest {
    #[serde(rename = "rdp_status")]
    RdpStatus,
    #[serde(rename = "set_rdp_enabled")]
    SetRdpEnabled { enabled: bool },
    #[serde(rename = "set_rdp_port")]
    SetRdpPort { port: u16 },
    #[serde(rename = "listen_port")]
    ListenPort { port: u16 },
    #[serde(rename = "elevation")]
    Elevation,
}

impl HelperRequest {
    /// 白名单判定：从 JSON 解析成功即通过（枚举没有 `Other`）。
    pub fn parse(json: &str) -> Result<HelperRequest, String> {
        serde_json::from_str(json).map_err(|e| format!("请求不在白名单内或字段非法: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ServerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listening: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
}

impl HelperResponse {
    fn ok() -> Self {
        Self { ok: true, error: None, status: None, listening: None, elevated: None }
    }
    fn err(msg: impl Into<String>) -> Self {
        Self { ok: false, error: Some(msg.into()), status: None, listening: None, elevated: None }
    }
}

/// 执行白名单请求（真实 helper 二进制与测试共用这一份逻辑）。
pub fn dispatch<S: ServerOps>(ops: &S, req: &HelperRequest) -> HelperResponse {
    match req {
        HelperRequest::RdpStatus => HelperResponse {
            status: Some(status(ops)),
            ..HelperResponse::ok()
        },
        HelperRequest::Elevation => HelperResponse {
            elevated: Some(ops.is_elevated()),
            ..HelperResponse::ok()
        },
        HelperRequest::ListenPort { port } => {
            if *port == 0 {
                return HelperResponse::err(ServerOpError::InvalidPort.to_string());
            }
            HelperResponse {
                listening: Some(ops.is_listening(*port)),
                ..HelperResponse::ok()
            }
        }
        HelperRequest::SetRdpEnabled { enabled } => match set_enabled(ops, *enabled) {
            Ok(()) => HelperResponse::ok(),
            Err(e) => HelperResponse::err(e.to_string()),
        },
        HelperRequest::SetRdpPort { port } => match change_port(ops, *port) {
            Ok(()) => HelperResponse::ok(),
            Err(e) => HelperResponse::err(e.to_string()),
        },
    }
}

/// 解析一行 JSON 请求并执行（helper 主程序用）。未知名 / 非法 JSON → ok=false，不 panic。
pub fn handle_request_json<S: ServerOps>(ops: &S, raw: &str) -> HelperResponse {
    match HelperRequest::parse(raw) {
        Ok(req) => dispatch(ops, &req),
        Err(e) => HelperResponse::err(e),
    }
}

/// 非 Windows 平台的占位实现：所有原语都明确失败（不静默返回假成功）。
pub struct UnimplementedOps;

impl ServerOps for UnimplementedOps {
    fn current_port(&self) -> u16 {
        DEFAULT_PORT
    }
    fn read_enabled(&self) -> bool {
        false
    }
    fn write_enabled(&self, _enabled: bool) -> Result<(), String> {
        Err("本平台未实现本机远程桌面管理".into())
    }
    fn write_port(&self, _port: u16) -> Result<(), String> {
        Err("本平台未实现本机远程桌面管理".into())
    }
    fn add_rule(&self, _port: u16) -> bool {
        false
    }
    fn remove_rule(&self, _port: u16) -> bool {
        false
    }
    fn remove_rules_except(&self, _keep: u16) {}
    fn is_listening(&self, _port: u16) -> bool {
        false
    }
    fn is_elevated(&self) -> bool {
        false
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn handle_request_json_rejects_unknown_op_and_garbage() {
        let m = Mock::new(3389, true);
        let r = handle_request_json(&m, r#"{"op":"run_command","cmd":"whoami"}"#);
        assert!(!r.ok);
        assert!(r.error.unwrap().contains("白名单"));
        let r2 = handle_request_json(&m, "not json");
        assert!(!r2.ok);
        let r3 = handle_request_json(&m, r#"{"op":"rdp_status"}"#);
        assert!(r3.ok);
        assert_eq!(r3.status.unwrap().port, 3389);
    }

    /// 记账版假实现：模拟注册表/防火墙的状态与失败注入。
    struct Mock {
        state: RefCell<MockState>,
    }
    struct MockState {
        port: u16,
        enabled: bool,
        elevated: bool,
        rules: Vec<u16>,
        fail_add: Option<u16>,
        fail_write: bool,
        listening: Vec<u16>,
        log: Vec<String>,
    }

    impl Mock {
        fn new(port: u16, enabled: bool) -> Self {
            Self {
                state: RefCell::new(MockState {
                    port,
                    enabled,
                    elevated: true,
                    rules: vec![port],
                    fail_add: None,
                    fail_write: false,
                    listening: vec![port],
                    log: Vec::new(),
                }),
            }
        }
    }

    impl ServerOps for Mock {
        fn current_port(&self) -> u16 {
            self.state.borrow().port
        }
        fn read_enabled(&self) -> bool {
            self.state.borrow().enabled
        }
        fn write_enabled(&self, enabled: bool) -> Result<(), String> {
            let mut s = self.state.borrow_mut();
            s.enabled = enabled;
            s.log.push(format!("write_enabled({enabled})"));
            Ok(())
        }
        fn write_port(&self, port: u16) -> Result<(), String> {
            let mut s = self.state.borrow_mut();
            s.log.push(format!("write_port({port})"));
            if s.fail_write {
                return Err("模拟注册表写入失败".into());
            }
            s.port = port;
            Ok(())
        }
        fn add_rule(&self, port: u16) -> bool {
            let mut s = self.state.borrow_mut();
            s.log.push(format!("add_rule({port})"));
            if s.fail_add == Some(port) {
                return false;
            }
            if !s.rules.contains(&port) {
                s.rules.push(port);
            }
            true
        }
        fn remove_rule(&self, port: u16) -> bool {
            let mut s = self.state.borrow_mut();
            s.log.push(format!("remove_rule({port})"));
            s.rules.retain(|p| *p != port);
            true
        }
        fn remove_rules_except(&self, keep: u16) {
            let mut s = self.state.borrow_mut();
            s.log.push(format!("remove_rules_except({keep})"));
            s.rules.retain(|p| *p == keep);
        }
        fn is_listening(&self, port: u16) -> bool {
            self.state.borrow().listening.contains(&port)
        }
        fn is_elevated(&self) -> bool {
            self.state.borrow().elevated
        }
    }

    #[test]
    fn change_port_happy_path_orders_new_rule_before_registry() {
        let m = Mock::new(3389, true);
        change_port(&m, 3390).unwrap();
        let s = m.state.borrow();
        assert_eq!(s.port, 3390);
        let i_add = s.log.iter().position(|l| l == "add_rule(3390)").unwrap();
        let i_wr = s.log.iter().position(|l| l == "write_port(3390)").unwrap();
        assert!(i_add < i_wr, "必须先放行新端口再改注册表");
        assert!(!s.rules.contains(&3389), "旧端口规则应被清掉");
        assert!(s.rules.contains(&3390));
    }

    #[test]
    fn change_port_rolls_back_when_registry_write_fails() {
        let m = Mock::new(3389, true);
        m.state.borrow_mut().fail_write = true;
        let err = change_port(&m, 3390).unwrap_err();
        assert!(matches!(err, ServerOpError::Registry(_)));
        let s = m.state.borrow();
        assert_eq!(s.port, 3389, "注册表未变");
        assert!(!s.rules.contains(&3390), "新规则应被回滚删除");
        assert!(s.rules.contains(&3389), "旧规则的放行仍在");
    }

    #[test]
    fn change_port_aborts_before_registry_when_rule_fails() {
        let m = Mock::new(3389, true);
        m.state.borrow_mut().fail_add = Some(3390);
        let err = change_port(&m, 3390).unwrap_err();
        assert!(matches!(err, ServerOpError::Firewall(_)));
        let s = m.state.borrow();
        assert_eq!(s.port, 3389);
        assert!(!s.log.iter().any(|l| l.starts_with("write_port")));
    }

    #[test]
    fn change_port_same_port_only_ensures_rule() {
        let m = Mock::new(3389, true);
        change_port(&m, 3389).unwrap();
        let s = m.state.borrow();
        assert!(!s.log.iter().any(|l| l.starts_with("write_port")));
        assert!(s.log.iter().any(|l| l == "add_rule(3389)"));
        assert!(s.rules.contains(&3389));
    }

    #[test]
    fn zero_port_rejected() {
        let m = Mock::new(3389, true);
        assert_eq!(change_port(&m, 0), Err(ServerOpError::InvalidPort));
    }

    #[test]
    fn non_elevated_refused() {
        let m = Mock::new(3389, true);
        m.state.borrow_mut().elevated = false;
        assert_eq!(change_port(&m, 3390), Err(ServerOpError::NotElevated));
        assert_eq!(set_enabled(&m, false), Err(ServerOpError::NotElevated));
    }

    #[test]
    fn dispatch_enforces_whitelist_and_roundtrips_json() {
        let m = Mock::new(3389, true);
        // 合法请求
        let req = HelperRequest::parse(r#"{"op":"set_rdp_port","port":3391}"#).unwrap();
        let resp = dispatch(&m, &req);
        assert!(resp.ok);
        assert_eq!(m.state.borrow().port, 3391);
        // 未知 op 被拒（枚举解析失败）
        assert!(HelperRequest::parse(r#"{"op":"run_command","cmd":"calc"}"#).is_err());
        // 状态查询：端口已换 3391，但 Mock 的监听表里只有旧 3389 → listening 必须如实为 false
        let resp = dispatch(&m, &HelperRequest::RdpStatus);
        let st = resp.status.unwrap();
        assert_eq!(st.port, 3391);
        assert!(st.enabled);
        assert!(!st.listening, "监听表无 3391，不能假报在线");
    }

    #[test]
    fn status_reflects_listening_of_current_port() {
        let m = Mock::new(3389, true);
        m.state.borrow_mut().listening = vec![3399];
        let st = status(&m);
        assert!(!st.listening);
        m.state.borrow_mut().listening = vec![3389];
        assert!(status(&m).listening);
    }
}
