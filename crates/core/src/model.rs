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
    // 原版 C# System.Text.Json 默认 PascalCase 序列化 GroupOptions，直接打开同一 data.db 必须读得懂。
    // 读兼容 snake_case（本重构早期版本写入的）与 camelCase；写沿用 snake_case（UI/HTTP API 契约不变），
    // 另保留原名键在 load_group_overrides 的 alias 处理见下方。
    #[serde(default, alias = "Resolution", skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(default, alias = "RedirectClipboard", alias = "redirectClipboard", skip_serializing_if = "Option::is_none")]
    pub redirect_clipboard: Option<bool>,
    #[serde(default, alias = "RedirectLocalDrive", alias = "redirectLocalDrive", skip_serializing_if = "Option::is_none")]
    pub redirect_local_drive: Option<bool>,
    #[serde(default, alias = "LocalDriveLetter", alias = "localDriveLetter", skip_serializing_if = "Option::is_none")]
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
