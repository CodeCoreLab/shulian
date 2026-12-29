//! 数据模型（对应 C# S01-S04 + GroupOptions）。

use serde::{Deserialize, Serialize};

/// 批量探活状态（S01 OnlineStatus）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnlineStatus {
    Unknown,
    Online,
    Offline,
}

/// 连接记录（S04 ConnectionItem）。字段与 `Connections` 表一一对应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionItem {
    pub id: i64,
    pub host: String,
    pub port: i32,
    pub user_name: String,
    /// 密文（前缀 D1$ / M1$ / L1$），不得明文落库。
    /// 对应 `Connections.Password` 列。
    pub secret_cipher: String,
    pub remark: String,
    pub sort_order: i32,
    pub group_name: String,
    pub last_connected_at: i64,
    pub protocol: String,
}

impl Default for ConnectionItem {
    fn default() -> Self {
        Self {
            id: 0,
            host: String::new(),
            port: 3389,
            user_name: "Administrator".into(),
            secret_cipher: String::new(),
            remark: String::new(),
            sort_order: 0,
            group_name: String::new(),
            last_connected_at: 0,
            protocol: "rdp".into(),
        }
    }
}

/// 分组级覆盖（只存差异，None = 继承全局）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_clipboard: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_local_drive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_drive_letter: Option<String>,
}

impl GroupOptions {
    pub fn is_all_inherited(&self) -> bool {
        self.resolution.is_none()
            && self.redirect_clipboard.is_none()
            && self.redirect_local_drive.is_none()
            && self.local_drive_letter.is_none()
    }
}
