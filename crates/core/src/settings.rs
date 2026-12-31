//! 全局设置模型（对齐原版 MainViewModel 选项持久化）。
//!
//! 键名与现版/原版 `SettingKeys` 逐字一致；布尔按原版写 `True`/`False`（读兼容 `1`/`0`）。
//! 17 个 mstsc 原生项存单键 JSON `options.custom_display`（字段名同原版 CustomDisplayState）。

use serde::{Deserialize, Serialize};

use crate::db::keys;
use crate::db::Database;
use crate::rdp::AdvancedOptions;

/// 原版 11 个分辨率预设（首项「全屏」= .rdp screen mode 2）。
pub const RESOLUTION_PRESETS: [&str; 11] = [
    "全屏",
    "1024*768",
    "1280*720",
    "1366*768",
    "1440*900",
    "1600*900",
    "1680*1050",
    "1920*1080",
    "1920*1200",
    "2560*1440",
    "3840*2160",
];

/// 全局设置快照（服务器 / 桌面壳 / UI 共用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub resolution: String,
    pub redirect_drive: bool,
    pub local_drive_letter: String,
    pub force_console: bool,
    pub redirect_clipboard: bool,
    pub sort_mode: String,
    pub auto_start: bool,
    pub close_to_tray: bool,
    pub minimize_to_tray: bool,
    pub esc_to_tray: bool,
    pub topmost: bool,
    /// 仅 Linux/macOS xfreerdp 生效：true 用 `/cert:tofu`（首次信任并记住），false 用 `/cert:ignore`。
    /// 默认 false 保持历史行为；安全敏感环境建议打开，否则中间人可截获凭据。
    #[serde(default)]
    pub verify_server_cert: bool,
    pub advanced: AdvancedOptions,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            resolution: "1920*1080".into(),
            redirect_drive: true,
            local_drive_letter: "*".into(),
            force_console: false,
            redirect_clipboard: true,
            sort_mode: "manual".into(),
            auto_start: false,
            close_to_tray: true,
            minimize_to_tray: true,
            esc_to_tray: false,
            topmost: false,
            verify_server_cert: false,
            advanced: AdvancedOptions::default(),
        }
    }
}

fn parse_bool(raw: Option<String>, default: bool) -> bool {
    match raw.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(v) if v == "1" || v == "true" || v == "yes" => true,
        Some(v) if v == "0" || v == "false" || v == "no" => false,
        _ => default,
    }
}

/// 规范化分辨率：去掉首尾空白；接受 `1920*1080`/`1920x1080`/`全屏`/空（=全屏，空串）。
/// 非法值（非 11 预设且不能解析为正宽×高）返回 Err，避免静默把「打错字」变成全屏。
pub fn normalize_resolution(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() {
        // 空串沿用原版语义 = 回落默认 1920*1080；要全屏请用「全屏」
        return Ok("1920*1080".into());
    }
    if t == "全屏" || RESOLUTION_PRESETS.contains(&t) {
        return Ok(t.to_string());
    }
    let (w, h) = crate::rdp::parse_resolution(t);
    match (w, h) {
        (Some(_), Some(_)) => {
            // 保留用户输入的分隔符形式（如 1920x1080），对齐原版「存原字符串、解析时再识别 * 或 x」
            Ok(t.to_string())
        }
        _ => Err("分辨率格式不正确（应为 全屏 或 宽*高，如 1920*1080，宽高 200-16384）".into()),
    }
}

fn is_valid_drive_letter(s: &str) -> bool {
    let bytes = s.as_bytes();
    match bytes {
        [c] => c.is_ascii_alphabetic(),
        [c, b':'] | [c, b'/'] | [c, b'\\'] => c.is_ascii_alphabetic(),
        [c, b':', b'\\'] => c.is_ascii_alphabetic(),
        _ => false,
    }
}

fn b(v: bool) -> &'static str {
    if v {
        "True"
    } else {
        "False"
    }
}

impl AppSettings {
    /// 读全量设置；缺失或损坏的键回落默认值（不阻断启动，对齐原版 LoadOptions）。
    pub fn load(db: &Database) -> Self {
        let d = Self::default();
        let g = |k: &str| db.get_setting(k).ok().flatten();
        let mut s = Self {
            resolution: g(keys::OPTION_RESOLUTION)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or(d.resolution),
            redirect_drive: parse_bool(g(keys::OPTION_REDIRECT_DRIVE), d.redirect_drive),
            local_drive_letter: g(keys::OPTION_LOCAL_DRIVE_LETTER)
                .map(|v| {
                    let t = v.trim();
                    if t.is_empty() || t == "全部盘符" { "*".to_string() } else { t.to_string() }
                })
                .unwrap_or(d.local_drive_letter),
            force_console: parse_bool(g(keys::OPTION_FORCE_CONSOLE), d.force_console),
            verify_server_cert: parse_bool(g(keys::OPTION_VERIFY_SERVER_CERT), d.verify_server_cert),
            redirect_clipboard: parse_bool(g(keys::OPTION_REDIRECT_CLIPBOARD), d.redirect_clipboard),
            sort_mode: match g(keys::OPTION_SORT_MODE).as_deref() {
                Some(v) if v.eq_ignore_ascii_case("recent") => "recent".into(),
                _ => "manual".into(),
            },
            auto_start: parse_bool(g(keys::OPTION_AUTO_START), d.auto_start),
            close_to_tray: parse_bool(g(keys::OPTION_CLOSE_TO_TRAY), d.close_to_tray),
            minimize_to_tray: parse_bool(g(keys::OPTION_MINIMIZE_TO_TRAY), d.minimize_to_tray),
            esc_to_tray: parse_bool(g(keys::OPTION_ESC_TO_TRAY), d.esc_to_tray),
            topmost: parse_bool(g(keys::OPTION_TOPMOST), d.topmost),
            advanced: g(keys::OPTION_CUSTOM_DISPLAY)
                .and_then(|raw| serde_json::from_str::<AdvancedOptions>(&raw).ok())
                .unwrap_or_default(),
        };
        // sort_mode 只认 manual/recent（手改库的脏值归位）
        if s.sort_mode != "recent" {
            s.sort_mode = "manual".into();
        }
        // 脏值归位：手改库或旧版 custom_display 含越界值时收敛到合法档，避免之后「改别的设置」被校验连带拒绝
        if !matches!(s.advanced.color_depth, 15 | 16 | 24 | 32) {
            s.advanced.color_depth = 32;
        }
        s.advanced.audio_mode = s.advanced.audio_mode.clamp(0, 2);
        s.advanced.keyboard_hook = s.advanced.keyboard_hook.clamp(0, 2);
        s.advanced.auth_level = s.advanced.auth_level.clamp(0, 2);
        s.advanced.connection_type = s.advanced.connection_type.clamp(0, 7);
        s
    }

    /// 写全量设置（每个键都落库，与原版「改一项即持久化」的最终态一致）。
    pub fn save(&self, db: &Database) -> crate::db::Result<()> {
        let adv = serde_json::to_string(&self.advanced)
            .map_err(|e| crate::db::DbError::Invalid(e.to_string()))?;
        // 事务内一次写完 12 个键：中途失败不会出现「写了一半的设置」。
        db.with_transaction(|tx| {
            let pairs = [
                (keys::OPTION_RESOLUTION, self.resolution.clone()),
                (keys::OPTION_REDIRECT_DRIVE, b(self.redirect_drive).to_string()),
                (keys::OPTION_LOCAL_DRIVE_LETTER, self.local_drive_letter.clone()),
                (keys::OPTION_FORCE_CONSOLE, b(self.force_console).to_string()),
                (keys::OPTION_VERIFY_SERVER_CERT, b(self.verify_server_cert).to_string()),
                (keys::OPTION_REDIRECT_CLIPBOARD, b(self.redirect_clipboard).to_string()),
                (keys::OPTION_SORT_MODE, self.sort_mode.clone()),
                (keys::OPTION_AUTO_START, b(self.auto_start).to_string()),
                (keys::OPTION_CLOSE_TO_TRAY, b(self.close_to_tray).to_string()),
                (keys::OPTION_MINIMIZE_TO_TRAY, b(self.minimize_to_tray).to_string()),
                (keys::OPTION_ESC_TO_TRAY, b(self.esc_to_tray).to_string()),
                (keys::OPTION_TOPMOST, b(self.topmost).to_string()),
                (keys::OPTION_CUSTOM_DISPLAY, adv.clone()),
            ];
            for (k, v) in pairs {
                tx.execute(
                    "INSERT INTO Settings (Key, Value) VALUES (?1, ?2)
                     ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value;",
                    rusqlite::params![k, v],
                )?;
            }
            Ok(())
        })
    }

    /// 校验枚举型字段（宽进严出：非法值拒绝，不写库）。
    pub fn validate(&self) -> Result<(), String> {
        if self.sort_mode != "manual" && self.sort_mode != "recent" {
            return Err("sort_mode 只能是 manual 或 recent".into());
        }
        normalize_resolution(&self.resolution)?;
        let dl = self.local_drive_letter.trim();
        if !dl.is_empty() && dl != "*" && dl != "全部盘符" && !is_valid_drive_letter(dl) {
            return Err("共享盘符只能是 *、全部盘符、单字母（如 D）或盘符（如 D: / D:////）".into());
        }
        let a = &self.advanced;
        if !matches!(a.color_depth, 15 | 16 | 24 | 32) {
            return Err("颜色深度只能是 15/16/24/32".into());
        }
        if !(0..=2).contains(&a.audio_mode) {
            return Err("远程音频模式只能是 0/1/2".into());
        }
        if !(0..=2).contains(&a.keyboard_hook) {
            return Err("键盘组合键模式只能是 0/1/2".into());
        }
        if !(0..=2).contains(&a.auth_level) {
            return Err("身份验证策略只能是 0/1/2".into());
        }
        if !(0..=7).contains(&a.connection_type) {
            return Err("连接速度只能是 0-7".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "shulian-settings-{tag}-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn defaults_match_original() {
        let p = tmp("defaults");
        let db = Database::open(&p).unwrap();
        let s = AppSettings::load(&db);
        assert_eq!(s, AppSettings::default());
        assert_eq!(s.resolution, "1920*1080");
        assert!(s.redirect_drive && s.redirect_clipboard);
        assert!(s.close_to_tray && s.minimize_to_tray && !s.esc_to_tray);
        assert!(!s.topmost && !s.auto_start);
        assert_eq!(s.advanced.color_depth, 32);
        assert_eq!(s.advanced.auth_level, 2);
        drop(db);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn saves_csharp_bool_literals_and_reads_back() {
        let p = tmp("save");
        let db = Database::open(&p).unwrap();
        let mut s = AppSettings::load(&db);
        s.resolution = "1600*900".into();
        s.topmost = true;
        s.auto_start = true;
        s.advanced.color_depth = 16;
        s.advanced.disable_wallpaper = true;
        s.save(&db).unwrap();
        // 布尔按原版写 True/False
        assert_eq!(db.get_setting(keys::OPTION_TOPMOST).unwrap().as_deref(), Some("True"));
        assert_eq!(db.get_setting(keys::OPTION_CLOSE_TO_TRAY).unwrap().as_deref(), Some("True"));
        let again = AppSettings::load(&db);
        assert_eq!(again, s);
        drop(db);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn reads_legacy_01_bools_and_original_custom_display() {
        let p = tmp("legacy");
        let db = Database::open(&p).unwrap();
        // 本重构早前版本写的 "1"/"0"
        db.set_setting(keys::OPTION_REDIRECT_DRIVE, "0").unwrap();
        db.set_setting(keys::OPTION_REDIRECT_CLIPBOARD, "1").unwrap();
        // 原版 data.db 的 options.custom_display（16 项旧字段，无 IsPreset）
        let raw = r#"{"UseMultiMon":true,"ColorDepth":24,"ShowConnectionBar":false,"AudioMode":1,"KeyboardHook":0,"RedirectPrinters":false,"DisableWallpaper":true,"AllowFontSmoothing":false,"AllowDesktopComposition":false,"DisableFullWindowDrag":true,"DisableMenuAnims":true,"DisableThemes":true,"BitmapCachePersist":false,"AutoReconnect":false,"AuthLevel":1,"ConnectionType":3,"UseWebAuth":true}"#;
        db.set_setting(keys::OPTION_CUSTOM_DISPLAY, raw).unwrap();
        let s = AppSettings::load(&db);
        assert!(!s.redirect_drive);
        assert!(s.redirect_clipboard);
        assert!(s.advanced.use_multi_mon);
        assert_eq!(s.advanced.color_depth, 24);
        assert!(s.advanced.disable_wallpaper);
        assert_eq!(s.advanced.connection_type, 3);
        assert!(s.advanced.use_web_auth);
        // 未知/损坏 JSON 回落默认值，不报错
        db.set_setting(keys::OPTION_CUSTOM_DISPLAY, "{broken").unwrap();
        assert_eq!(AppSettings::load(&db).advanced, AdvancedOptions::default());
        drop(db);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn validate_rejects_out_of_range() {
        let mut s = AppSettings::default();
        assert!(s.validate().is_ok());
        s.sort_mode = "bogus".into();
        assert!(s.validate().is_err());
        s.sort_mode = "manual".into();
        s.advanced.color_depth = 20;
        assert!(s.validate().is_err());
        s.advanced.color_depth = 32;
        s.advanced.audio_mode = 3;
        assert!(s.validate().is_err());
        s.advanced.audio_mode = 2;
        s.advanced.auth_level = 9;
        assert!(s.validate().is_err());
        s.advanced.auth_level = 2;
        s.advanced.connection_type = 8;
        assert!(s.validate().is_err());
    }
}
