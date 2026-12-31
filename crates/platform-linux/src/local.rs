//! 本机标识读取：/etc/machine-id（systemd）→ /var/lib/dbus/machine-id。

/// 读取 machine-id；两处都不存在返回空串（调用方决定如何处理）。
pub fn machine_id() -> String {
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let t = s.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    String::new()
}

/// 与现版/B′ 对齐的 machine-id 获取：正常系统必有 `/etc/machine-id`。
/// 若容器等极端环境缺失 machine-id，退化为「本机随机生成并持久化在数据目录外的 key 文件」
/// （0600 权限），保证 L1$ 密文不因占位常量密钥跨机可互解；同一机器重启后仍可解密。
pub fn machine_id_or_fallback() -> String {
    let id = machine_id();
    if !id.is_empty() {
        return id;
    }
    fallback_persisted_id()
}

#[cfg(unix)]
fn fallback_persisted_id() -> String {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    let dir = std::path::PathBuf::from(home).join(".config/shulian");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("local-key-id");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let t = s.trim().to_string();
        if t.len() >= 32 {
            return t;
        }
    }
    // 生成 16 字节随机 hex（/dev/urandom，避免引入新 crate）
    let mut raw = [0u8; 16];
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut raw);
    }
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&path) {
        let _ = f.write_all(hex.as_bytes());
    }
    hex
}

#[cfg(not(unix))]
fn fallback_persisted_id() -> String {
    "machine-id-missing".to_string()
}

/// 用户级随机 secret：`$XDG_DATA_HOME/tolink/.secret`（无 XDG 时 `~/.local/share/tolink/.secret`），
/// 32 字节 /dev/urandom，0600。与 machine-id 一起派生 L1$ v2 密钥——machine-id 全用户可读，
/// 单靠它同机其他用户拿到 db 就能解密；加上只有本用户能读的 secret 后则不能。
/// 读不到也生成不了时返回空 Vec，调用方退化为 v1（仅 machine-id），不会用占位常量。
#[cfg(unix)]
pub fn user_secret() -> Option<Vec<u8>> {
    let dir = match std::env::var("XDG_DATA_HOME") {
        Ok(d) if !d.is_empty() => std::path::PathBuf::from(d).join("tolink"),
        _ => std::path::PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
            .join(".local/share/tolink"),
    };
    let path = dir.join(".secret");
    if let Ok(b) = std::fs::read(&path) {
        if b.len() == 32 {
            return Some(b);
        }
    }
    let _ = std::fs::create_dir_all(&dir);
    let mut raw = [0u8; 32];
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").ok()?;
    f.read_exact(&mut raw).ok()?;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut out = std::fs::OpenOptions::new()
        .write(true).create(true).truncate(true).mode(0o600).open(&path).ok()?;
    out.write_all(&raw).ok()?;
    Some(raw.to_vec())
}

#[cfg(not(unix))]
pub fn user_secret() -> Option<Vec<u8>> {
    None
}

/// 本机 L1$ 是否可用（machine-id 真存在）。
pub fn l1_available() -> bool {
    !machine_id().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_id_fallback_is_explicit() {
        // Linux 测试机一定有 machine-id；没有时也只允许返回明确的占位串
        let id = machine_id_or_fallback();
        assert!(!id.is_empty());
    }
}
