//! shulian-updater 库：清单验签、下载校验、安装阶段（供 main 与集成测试共用）。

pub mod apply;
pub mod manifest;
pub mod net;
pub mod proc;

use std::path::PathBuf;

/// 更新器日志：`%LOCALAPPDATA%\\StarCodeDev\\<tool_id>\\updater.log`（Linux：`~/.local/share/StarCodeDev/<tool_id>/updater.log`）。
pub struct Log {
    path: PathBuf,
}

impl Log {
    pub fn init(tool_id: &str) -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join("StarCodeDev").join(tool_id);
        let _ = std::fs::create_dir_all(&dir);
        Self {
            path: dir.join("updater.log"),
        }
    }

    pub fn write(&self, msg: &str) {
        use std::io::Write;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "[{now}] {msg}");
        }
        // 同时打到 stderr：CI 可见
        eprintln!("[updater] {msg}");
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// 从 exe 同目录读 `update-config.json`。
pub fn load_config(exe_dir: &std::path::Path) -> Result<manifest::ToolConfig, String> {
    let p = exe_dir.join("update-config.json");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("读取 {} 失败: {e}", p.display()))?;
    let cfg: manifest::ToolConfig =
        serde_json::from_str(&text).map_err(|e| format!("解析 update-config.json 失败: {e}"))?;
    manifest::validate_config(&cfg)?;
    Ok(cfg)
}
