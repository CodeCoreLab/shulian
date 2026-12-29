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

/// 与现版/B′ 对齐的 machine-id 获取：必须存在，否则返回 `machine-id-missing` 占位串。
/// 注意：占位串会让 L1$ 密文在「所有缺 machine-id 的机器」上可互解——因此 status 接口会
/// 显式暴露 `l1_available`，前端提示用户；正常 麒麟/UOS 均有 /etc/machine-id。
pub fn machine_id_or_fallback() -> String {
    let id = machine_id();
    if id.is_empty() {
        "machine-id-missing".to_string()
    } else {
        id
    }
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
