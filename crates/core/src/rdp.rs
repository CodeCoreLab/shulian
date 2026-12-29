//! .rdp 文件生成 + 选项（对应 C# S13 RdpLauncher / RdpOptions）。
//! 纯逻辑，无平台依赖；测试可直接断言输出。

use crate::model::GroupOptions;

/// 「全部驱动器」协议取值：`*` 同时覆盖已有盘与后插 U 盘。
pub const ALL_DRIVES: &str = "*";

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
    pub redirect_clipboard: bool,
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
        let ch = t.chars().next().unwrap_or(' ');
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

/// 生成 .rdp 文件内容（键序与现版一致）。
pub fn build_rdp_content(opt: &RdpOptions) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "full address:s:{}:{}\r\n",
        RdpOptions::sanitize(&opt.host),
        opt.port
    ));
    s.push_str(&format!("username:s:{}\r\n", RdpOptions::sanitize(&opt.user_name)));
    s.push_str("prompt for credentials:i:0\r\n");
    s.push_str("authentication level:i:2\r\n");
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
    pub redirect_clipboard: bool,
}

/// 解析 `1920*1080` / `1920x1080`；任何不可解析值 → (None, None) 即全屏。
pub fn parse_resolution(raw: &str) -> (Option<i32>, Option<i32>) {
    let t = raw.trim();
    let mut it = t.split(|c| c == '*' || c == 'x' || c == 'X' || c == '×');
    let (Some(w), Some(h), None) = (it.next(), it.next(), it.next()) else {
        return (None, None);
    };
    let (Ok(w), Ok(h)) = (w.trim().parse::<i32>(), h.trim().parse::<i32>()) else {
        return (None, None);
    };
    if w > 0 && h > 0 {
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
        redirect_clipboard,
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
            redirect_clipboard: true,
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
            redirect_clipboard: true,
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
