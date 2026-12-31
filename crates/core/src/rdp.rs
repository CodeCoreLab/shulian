//! .rdp 文件生成 + 选项（对应原版 RdpLauncher / RdpOptions v2.1.2）。
//! 纯逻辑，无平台依赖；测试可直接断言输出。

use crate::model::GroupOptions;
use serde::{Deserialize, Serialize};

/// 「全部驱动器」协议取值：`*` 同时覆盖已有盘与后插 U 盘。
pub const ALL_DRIVES: &str = "*";

/// 设置页「显示 / 本地资源 / 体验 / 高级」17 个 mstsc 原生项（原版 CustomDisplayState）。
/// 默认值 = mstsc 默认值（原版 v2.1.2：全部无条件写出，改了设置才产生差异）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedOptions {
    /// 原版 JSON 固定带此字段（v2.1.2 起无预设/自定义之分，仅作兼容回写）
    #[serde(rename = "IsPreset")]
    pub is_preset: bool,
    #[serde(rename = "UseMultiMon")]
    pub use_multi_mon: bool,
    #[serde(rename = "ColorDepth")]
    pub color_depth: i32,
    #[serde(rename = "ShowConnectionBar")]
    pub show_connection_bar: bool,
    #[serde(rename = "AudioMode")]
    pub audio_mode: i32,
    #[serde(rename = "KeyboardHook")]
    pub keyboard_hook: i32,
    #[serde(rename = "RedirectPrinters")]
    pub redirect_printers: bool,
    #[serde(rename = "DisableWallpaper")]
    pub disable_wallpaper: bool,
    #[serde(rename = "AllowFontSmoothing")]
    pub allow_font_smoothing: bool,
    #[serde(rename = "AllowDesktopComposition")]
    pub allow_desktop_composition: bool,
    #[serde(rename = "DisableFullWindowDrag")]
    pub disable_full_window_drag: bool,
    #[serde(rename = "DisableMenuAnims")]
    pub disable_menu_anims: bool,
    #[serde(rename = "DisableThemes")]
    pub disable_themes: bool,
    #[serde(rename = "BitmapCachePersist")]
    pub bitmap_cache_persist: bool,
    #[serde(rename = "AutoReconnect")]
    pub auto_reconnect: bool,
    #[serde(rename = "AuthLevel")]
    pub auth_level: i32,
    #[serde(rename = "ConnectionType")]
    pub connection_type: i32,
    #[serde(rename = "UseWebAuth")]
    pub use_web_auth: bool,
}

impl Default for AdvancedOptions {
    fn default() -> Self {
        Self {
            is_preset: false,
            use_multi_mon: false,
            color_depth: 32,
            show_connection_bar: true,
            audio_mode: 0,
            keyboard_hook: 2,
            redirect_printers: true,
            disable_wallpaper: false,
            allow_font_smoothing: true,
            allow_desktop_composition: true,
            disable_full_window_drag: false,
            disable_menu_anims: false,
            disable_themes: false,
            bitmap_cache_persist: true,
            auto_reconnect: true,
            auth_level: 2,
            connection_type: 7,
            use_web_auth: false,
        }
    }
}

/// 单条连接的有效选项（全局默认 + 分组覆盖合并后的结果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpOptions {
    pub host: String,
    pub port: i32,
    pub user_name: String,
    /// 明文密码——只用于交给凭据存储（CredWriteW / xfreerdp 凭据文件），绝不进 .rdp 文本。
    pub secret: String,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub redirect_local_drive: bool,
    pub local_drive_letter: String,
    pub force_console: bool,
    /// 仅 xfreerdp 生效：true → /cert:tofu，false → /cert:ignore。安全策略，不允许分组覆盖。
    pub verify_server_cert: bool,
    pub redirect_clipboard: bool,
    /// 17 个 mstsc 原生项（全局设置，无分组覆盖）。
    pub advanced: AdvancedOptions,
}

impl RdpOptions {
    /// 归一成 `D:\;`；`*` 原样返回；非法输入返回空串。
    pub fn normalize_drive_spec(letter: &str) -> String {
        let t = letter.trim();
        if t.is_empty() {
            return String::new();
        }
        if t == ALL_DRIVES {
            return ALL_DRIVES.to_string();
        }
        // 只接受首字符为 ASCII 字母，其余字符只能是盘符后缀符号（拒绝中文等非 ASCII 时按字节切片 panic 与参数注入）
        let mut chars = t.chars();
        let ch = chars.next().unwrap_or(' ');
        if !ch.is_ascii_alphabetic() || !chars.all(|c| matches!(c, ':' | '\\' | ';' | '/')) {
            return String::new();
        }
        let up = ch.to_ascii_uppercase();
        if !up.is_ascii_uppercase() {
            return String::new();
        }
        format!("{up}:\\;")
    }

    /// 剔除 CR/LF 及控制字符：防止用户输入在 .rdp 里注入新的配置项。
    pub fn sanitize(value: &str) -> String {
        value.chars().filter(|c| !c.is_control()).collect()
    }
}

/// 生成 .rdp 文件内容（键序对齐原版 v2.1.2：基础键 → 尺寸/剪贴板/盘符/console → 17 个原生项）。
pub fn build_rdp_content(opt: &RdpOptions) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "full address:s:{}:{}\r\n",
        RdpOptions::sanitize(&opt.host),
        opt.port
    ));
    s.push_str(&format!("username:s:{}\r\n", RdpOptions::sanitize(&opt.user_name)));
    s.push_str("prompt for credentials:i:0\r\n");
    s.push_str("authentication level:i:0\r\n");
    s.push_str("enablecredsspsupport:i:1\r\n");

    let has_size = matches!((opt.width, opt.height), (Some(w), Some(h)) if w > 0 && h > 0);
    if has_size {
        s.push_str("screen mode id:i:1\r\n");
        s.push_str(&format!("desktopwidth:i:{}\r\n", opt.width.unwrap()));
        s.push_str(&format!("desktopheight:i:{}\r\n", opt.height.unwrap()));
    } else {
        s.push_str("screen mode id:i:2\r\n");
    }

    // mstsc 显式关闭优先，键缺失按禁用处理 → 必须写出
    s.push_str(&format!(
        "redirectclipboard:i:{}\r\n",
        if opt.redirect_clipboard { 1 } else { 0 }
    ));

    if opt.redirect_local_drive {
        let spec = RdpOptions::normalize_drive_spec(&opt.local_drive_letter);
        if !spec.is_empty() {
            s.push_str(&format!("drivestoredirect:s:{spec}\r\n"));
        }
    }
    if opt.force_console {
        s.push_str("connect to console:i:1\r\n");
    }

    // 以下 17 键无条件写出（对齐原版 v2.1.2）。authentication level / enablecredsspsupport
    // 在此再次出现：后写者为准，mstsc 按最后一次读取（原版同实现）。
    let a = &opt.advanced;
    s.push_str(&format!("use multimon:i:{}\r\n", if a.use_multi_mon { 1 } else { 0 }));
    s.push_str(&format!("session bpp:i:{}\r\n", a.color_depth));
    s.push_str(&format!(
        "displayconnectionbar:i:{}\r\n",
        if a.show_connection_bar { 1 } else { 0 }
    ));
    s.push_str(&format!("audiomode:i:{}\r\n", a.audio_mode));
    s.push_str(&format!("keyboardhook:i:{}\r\n", a.keyboard_hook));
    s.push_str(&format!(
        "redirectprinters:i:{}\r\n",
        if a.redirect_printers { 1 } else { 0 }
    ));
    s.push_str(&format!("connection type:i:{}\r\n", a.connection_type));
    s.push_str(&format!(
        "disable wallpaper:i:{}\r\n",
        if a.disable_wallpaper { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "allow font smoothing:i:{}\r\n",
        if a.allow_font_smoothing { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "allow desktop composition:i:{}\r\n",
        if a.allow_desktop_composition { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "disable full window drag:i:{}\r\n",
        if a.disable_full_window_drag { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "disable menu anims:i:{}\r\n",
        if a.disable_menu_anims { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "disable themes:i:{}\r\n",
        if a.disable_themes { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "bitmapcachepersistenable:i:{}\r\n",
        if a.bitmap_cache_persist { 1 } else { 0 }
    ));
    s.push_str(&format!(
        "autoreconnection enabled:i:{}\r\n",
        if a.auto_reconnect { 1 } else { 0 }
    ));
    s.push_str(&format!("authentication level:i:{}\r\n", a.auth_level));
    s.push_str(&format!(
        "enablecredsspsupport:i:{}\r\n",
        if a.use_web_auth { 0 } else { 1 }
    ));
    s
}

/// 全局默认 + 分组覆盖 → 生效值（None = 继承全局）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalDefaults {
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub redirect_local_drive: bool,
    pub local_drive_letter: String,
    pub force_console: bool,
    pub verify_server_cert: bool,
    pub redirect_clipboard: bool,
    pub advanced: AdvancedOptions,
}

impl Default for GlobalDefaults {
    fn default() -> Self {
        Self {
            width: None,
            height: None,
            redirect_local_drive: true,
            local_drive_letter: ALL_DRIVES.into(),
            force_console: false,
            verify_server_cert: false,
            redirect_clipboard: true,
            advanced: AdvancedOptions::default(),
        }
    }
}

/// 解析 `1920*1080` / `1920x1080`；任何不可解析值（含「全屏」）→ (None, None) 即全屏。
pub fn parse_resolution(raw: &str) -> (Option<i32>, Option<i32>) {
    let t = raw.trim();
    if t.is_empty() || t == "全屏" {
        return (None, None);
    }
    let mut it = t.split(['*', 'x', 'X', '×']);
    let (Some(w), Some(h), None) = (it.next(), it.next(), it.next()) else {
        return (None, None);
    };
    let (Ok(w), Ok(h)) = (w.trim().parse::<i32>(), h.trim().parse::<i32>()) else {
        return (None, None);
    };
    if (200..=16384).contains(&w) && (200..=16384).contains(&h) {
        (Some(w), Some(h))
    } else {
        (None, None)
    }
}

/// 分组覆盖应用规则：只覆盖 Some 的字段，None 保持全局值。
pub fn effective_options(
    host: &str,
    port: i32,
    user_name: &str,
    secret: &str,
    global: &GlobalDefaults,
    group: Option<&GroupOptions>,
) -> RdpOptions {
    let mut width = global.width;
    let mut height = global.height;
    let mut redirect_clipboard = global.redirect_clipboard;
    let mut redirect_local_drive = global.redirect_local_drive;
    let mut local_drive_letter = global.local_drive_letter.clone();

    if let Some(g) = group {
        if let Some(res) = g.resolution.as_deref() {
            let (w, h) = parse_resolution(res);
            width = w;
            height = h;
        }
        if let Some(v) = g.redirect_clipboard {
            redirect_clipboard = v;
        }
        if let Some(v) = g.redirect_local_drive {
            redirect_local_drive = v;
        }
        if let Some(v) = g.local_drive_letter.as_deref() {
            local_drive_letter = v.to_string();
        }
    }

    RdpOptions {
        host: host.to_string(),
        port,
        user_name: user_name.to_string(),
        secret: secret.to_string(),
        width,
        height,
        redirect_local_drive,
        local_drive_letter,
        force_console: global.force_console,
        verify_server_cert: global.verify_server_cert,
        redirect_clipboard,
        advanced: global.advanced.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> RdpOptions {
        RdpOptions {
            host: "10.0.0.5".into(),
            port: 3389,
            user_name: "Administrator".into(),
            secret: "p".into(),
            width: Some(1920),
            height: Some(1080),
            redirect_local_drive: true,
            local_drive_letter: "*".into(),
            force_console: false,
            verify_server_cert: false,
            redirect_clipboard: true,
            advanced: AdvancedOptions::default(),
        }
    }

    #[test]
    fn rdp_keys_in_order() {
        let c = build_rdp_content(&opts());
        let lines: Vec<&str> = c.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lines[0], "full address:s:10.0.0.5:3389");
        assert!(lines.contains(&"screen mode id:i:1"));
        assert!(lines.contains(&"desktopwidth:i:1920"));
        assert!(lines.contains(&"redirectclipboard:i:1"));
        assert!(lines.contains(&"drivestoredirect:s:*"));
    }

    #[test]
    fn advanced_keys_written_with_defaults() {
        let c = build_rdp_content(&opts());
        let lines: Vec<&str> = c.split("\r\n").filter(|l| !l.is_empty()).collect();
        // 17 个原生项按原版顺序写在尾部
        let tail = &lines[lines.len() - 17..];
        assert_eq!(
            tail,
            [
                "use multimon:i:0",
                "session bpp:i:32",
                "displayconnectionbar:i:1",
                "audiomode:i:0",
                "keyboardhook:i:2",
                "redirectprinters:i:1",
                "connection type:i:7",
                "disable wallpaper:i:0",
                "allow font smoothing:i:1",
                "allow desktop composition:i:1",
                "disable full window drag:i:0",
                "disable menu anims:i:0",
                "disable themes:i:0",
                "bitmapcachepersistenable:i:1",
                "autoreconnection enabled:i:1",
                "authentication level:i:2",
                "enablecredsspsupport:i:1",
            ]
        );
        // 基础区仍有原版的 authentication level:i:0（后写者为准）
        assert!(lines.contains(&"authentication level:i:0"));
    }

    #[test]
    fn advanced_overrides_flip_keys() {
        let mut o = opts();
        o.advanced = AdvancedOptions {
            is_preset: false,
            use_multi_mon: true,
            color_depth: 16,
            show_connection_bar: false,
            audio_mode: 2,
            keyboard_hook: 0,
            redirect_printers: false,
            disable_wallpaper: true,
            allow_font_smoothing: false,
            allow_desktop_composition: false,
            disable_full_window_drag: true,
            disable_menu_anims: true,
            disable_themes: true,
            bitmap_cache_persist: false,
            auto_reconnect: false,
            auth_level: 0,
            connection_type: 2,
            use_web_auth: true,
        };
        let c = build_rdp_content(&o);
        for k in [
            "use multimon:i:1",
            "session bpp:i:16",
            "displayconnectionbar:i:0",
            "audiomode:i:2",
            "keyboardhook:i:0",
            "redirectprinters:i:0",
            "connection type:i:2",
            "disable wallpaper:i:1",
            "allow font smoothing:i:0",
            "allow desktop composition:i:0",
            "disable full window drag:i:1",
            "disable menu anims:i:1",
            "disable themes:i:1",
            "bitmapcachepersistenable:i:0",
            "autoreconnection enabled:i:0",
        ] {
            assert!(c.contains(k), "缺少 {k}");
        }
        // 同键两次：最后一次覆盖（auth 0 / credssp 0）
        assert!(c.trim_end().ends_with("authentication level:i:0\r\nenablecredsspsupport:i:0"));
    }

    #[test]
    fn advanced_json_roundtrip_defaults() {
        // 与原版 data.db 中 options.custom_display 的字段名/默认值对齐
        let raw = r#"{"IsPreset":true,"UseMultiMon":false,"ColorDepth":16,"ShowConnectionBar":false,"AudioMode":2,"KeyboardHook":2,"RedirectPrinters":false,"DisableWallpaper":true,"AllowFontSmoothing":false,"AllowDesktopComposition":false,"DisableFullWindowDrag":true,"DisableMenuAnims":true,"DisableThemes":false,"BitmapCachePersist":true,"AutoReconnect":true,"AuthLevel":2,"ConnectionType":7,"UseWebAuth":false}"#;
        let a: AdvancedOptions = serde_json::from_str(raw).unwrap();
        assert_eq!(a.color_depth, 16);
        assert!(!a.show_connection_bar);
        assert_eq!(a.audio_mode, 2);
        assert!(a.disable_wallpaper);
        let empty: AdvancedOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, AdvancedOptions::default());
        assert_eq!(empty.color_depth, 32);
        assert_eq!(empty.auth_level, 2);
        assert_eq!(empty.connection_type, 7);
    }

    #[test]
    fn secret_never_in_rdp_text() {
        let mut o = opts();
        o.secret = "TOPSECRET".into();
        assert!(!build_rdp_content(&o).contains("TOPSECRET"));
    }

    #[test]
    fn crlf_injection_is_stripped() {
        let mut o = opts();
        o.host = "h\r\nadministrative mode:i:1".into();
        let c = build_rdp_content(&o);
        assert_eq!(c.matches("administrative mode").count(), 1);
        assert!(c.starts_with("full address:s:hadministrative mode:i:1:3389"));
    }

    #[test]
    fn drive_spec_normalization() {
        assert_eq!(RdpOptions::normalize_drive_spec("D"), "D:\\;");
        assert_eq!(RdpOptions::normalize_drive_spec("d:\\"), "D:\\;");
        assert_eq!(RdpOptions::normalize_drive_spec("*"), "*");
        assert_eq!(RdpOptions::normalize_drive_spec("1"), "");
    }

    #[test]
    fn resolution_parsing() {
        assert_eq!(parse_resolution("1920*1080"), (Some(1920), Some(1080)));
        assert_eq!(parse_resolution("1920x1080"), (Some(1920), Some(1080)));
        assert_eq!(parse_resolution("全屏"), (None, None));
        assert_eq!(parse_resolution("bad"), (None, None));
        assert_eq!(parse_resolution("0*0"), (None, None));
    }

    #[test]
    fn group_override_only_fills_some() {
        let g = GlobalDefaults {
            width: Some(1280),
            height: Some(720),
            redirect_local_drive: true,
            local_drive_letter: "*".into(),
            force_console: false,
            verify_server_cert: false,
            redirect_clipboard: true,
            advanced: AdvancedOptions::default(),
        };
        let ov = GroupOptions {
            resolution: Some("1920*1080".into()),
            redirect_clipboard: Some(false),
            ..Default::default()
        };
        let e = effective_options("h", 3389, "u", "p", &g, Some(&ov));
        assert_eq!((e.width, e.height), (Some(1920), Some(1080)));
        assert!(!e.redirect_clipboard);
        assert!(e.redirect_local_drive);
        assert_eq!(e.local_drive_letter, "*");
    }
}
