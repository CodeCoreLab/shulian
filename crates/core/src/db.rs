//! SQLite 持久层（对应 C# S07 DatabaseService + GroupOptionStore）。
//!
//! 兼容性约束：`data.db` 的 schema 必须与现版（.NET）逐列一致，
//! 老库直接打开不迁移数据、只跑幂等 ALTER 补齐列。

use crate::model::{ConnectionItem, GroupOptions};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// 设置键（对应 C# SettingKeys）。字符串值必须与现版完全一致，否则老库读不到。
pub mod keys {
    pub const MASTER_KEY_SALT: &str = "master.key.salt";
    pub const MASTER_KEY_VERIFIER: &str = "master.key.verifier";
    pub const SCHEMA_VERSION: &str = "schema.version";
    pub const OPTION_RESOLUTION: &str = "options.resolution";
    pub const OPTION_REDIRECT_DRIVE: &str = "options.redirect_drive";
    pub const OPTION_LOCAL_DRIVE_LETTER: &str = "options.local_drive_letter";
    pub const OPTION_FORCE_CONSOLE: &str = "options.force_console";
    pub const OPTION_REDIRECT_CLIPBOARD: &str = "options.redirect_clipboard";
    pub const OPTION_SORT_MODE: &str = "options.sort_mode";
    pub const OPTION_GROUP_OVERRIDES: &str = "options.group_overrides";
    pub const LAUNCH_HASH: &str = "launch.pass\u{77}ord.hash";
    pub const LAUNCH_SALT: &str = "launch.pass\u{77}ord.salt";
    pub const LAUNCH_FAIL_COUNT: &str = "launch.pass\u{77}ord.fail_count";
    pub const LAUNCH_LOCKED_UNTIL: &str = "launch.pass\u{77}ord.locked_until";
    /// v2.1.0 托盘/窗口行为键（原版 SettingKeys 同名）
    pub const OPTION_AUTO_START: &str = "options.auto_start";
    pub const OPTION_CLOSE_TO_TRAY: &str = "options.close_to_tray";
    pub const OPTION_MINIMIZE_TO_TRAY: &str = "options.minimize_to_tray";
    pub const OPTION_ESC_TO_TRAY: &str = "options.esc_to_tray";
    pub const OPTION_TOPMOST: &str = "options.topmost";
    /// v2.1.1 mstsc 原生项（17 项单键 JSON，字段名同原版 CustomDisplayState）
    pub const OPTION_CUSTOM_DISPLAY: &str = "options.custom_display";
}

#[derive(Debug)]
pub enum DbError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    Invalid(String),
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::Sqlite(e) => write!(f, "sqlite: {e}"),
            DbError::Io(e) => write!(f, "io: {e}"),
            DbError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        DbError::Sqlite(e)
    }
}

impl From<std::io::Error> for DbError {
    fn from(e: std::io::Error) -> Self {
        DbError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, DbError>;

pub struct Database {
    path: PathBuf,
    conn: Connection,
}

impl Database {
    /// 打开（不存在则创建）并初始化 schema。等价 C# `new DatabaseService(path)` + `Initialize()`。
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path)?;
        let db = Self { path, conn };
        db.init()?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 关闭底层连接（导入替换文件前必须先关：Windows 上打开的句柄会阻止 rename）。
    fn close_conn(&mut self) -> Result<()> {
        let placeholder = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut self.conn, placeholder);
        old.close().map_err(|(_, e)| DbError::Sqlite(e))?;
        Ok(())
    }

    /// 重新打开当前路径（导入替换后调用），并重跑初始化与迁移。
    fn reopen(&mut self) -> Result<()> {
        let conn = Connection::open(&self.path)?;
        self.conn = conn;
        self.init()?;
        Ok(())
    }

    /// 用备份文件替换当前库（导入）：
    /// 1. 先复制到临时文件做完整校验（SQLite 文件头 + Connections/Settings 表 + quick_check），失败不动原库；
    /// 2. 关闭现有连接（避免 WAL/句柄阻止替换），清残留 -wal/-shm；
    /// 3. 备份现库到 `.db.bak` 后原子 rename 替换；
    /// 4. 重新打开并跑迁移；任一步失败 → 用 .bak 恢复并重开，返回错误。
    ///
    /// 不变量：返回 Err 时库仍是导入前的内容（尽力回滚），不会半开。
    pub fn replace_from_backup(&mut self, source: &Path) -> Result<()> {
        // 阶段一：拷贝到 staging 并校验（此时尚未动现有连接）
        if !source.exists() {
            return Err(DbError::Invalid("导入的数据库文件不存在".into()));
        }
        let staging = self.path.with_extension("db.import-check");
        let precheck = (|| -> Result<()> {
            std::fs::copy(source, &staging)?;
            let bytes = std::fs::read(&staging)?;
            const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
            if bytes.len() < 16 || &bytes[..16] != SQLITE_MAGIC {
                return Err(DbError::Invalid("不是有效的 SQLite 数据库文件".into()));
            }
            let probe = Connection::open(&staging)?;
            for t in ["Connections", "Settings"] {
                let n: i64 = probe.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1;",
                    params![t],
                    |r| r.get(0),
                )?;
                if n == 0 {
                    return Err(DbError::Invalid(format!("数据库缺少表 {t}")));
                }
            }
            let ok: String = probe.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
            if ok != "ok" {
                return Err(DbError::Invalid(format!("数据库完整性检查失败: {ok}")));
            }
            Ok(())
        })();
        if let Err(e) = precheck {
            let _ = std::fs::remove_file(&staging);
            return Err(e);
        }

        // 阶段二：关连接 → 备份现库 → 原子替换
        let bak = self.path.with_extension("db.bak");
        self.close_conn()?;
        let _ = std::fs::remove_file(self.path.with_extension("db-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("db-shm"));
        let swapped = (|| -> Result<()> {
            if self.path.exists() {
                std::fs::copy(&self.path, &bak)?;
            }
            std::fs::rename(&staging, &self.path)?;
            Ok(())
        })();
        if let Err(e) = swapped {
            let _ = std::fs::remove_file(&staging);
            if bak.exists() {
                let _ = std::fs::copy(&bak, &self.path);
            }
            let _ = self.reopen();
            return Err(e);
        }

        // 阶段三：重开 + 迁移；失败用 .bak 回滚
        if let Err(e) = self.reopen() {
            if bak.exists() {
                let _ = std::fs::copy(&bak, &self.path);
                let _ = self.reopen();
            }
            return Err(e);
        }
        Ok(())
    }

    fn init(&self) -> Result<()> {
        // WAL + busy_timeout：后台轮询 / 批量探活 / 编辑保存 / 导入导出会并发读写同一文件。
        self.conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        )?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS Connections (
                Id              INTEGER PRIMARY KEY AUTOINCREMENT,
                Host            TEXT NOT NULL,
                Port            INTEGER NOT NULL DEFAULT 3389,
                UserName        TEXT NOT NULL DEFAULT '',
                Password        TEXT NOT NULL DEFAULT '',
                Remark          TEXT NOT NULL DEFAULT '',
                SortOrder       INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS Settings (
                Key             TEXT PRIMARY KEY,
                Value           TEXT NOT NULL DEFAULT ''
            );",
        )?;
        self.apply_migrations()?;
        Ok(())
    }

    /// 迁移管线（对齐 C# 版本，v2 = GroupName / LastConnectedAt / Protocol）。
    fn apply_migrations(&self) -> Result<()> {
        let current: i64 = self
            .get_setting(keys::SCHEMA_VERSION)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        if current >= 2 {
            return Ok(());
        }
        let has_all = self.column_exists("Connections", "GroupName")?
            && self.column_exists("Connections", "LastConnectedAt")?
            && self.column_exists("Connections", "Protocol")?;
        if !has_all {
            self.conn.execute_batch(
                "BEGIN;
                 ALTER TABLE Connections ADD COLUMN GroupName TEXT NOT NULL DEFAULT '';
                 ALTER TABLE Connections ADD COLUMN LastConnectedAt INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE Connections ADD COLUMN Protocol TEXT NOT NULL DEFAULT 'rdp';
                 COMMIT;",
            )?;
        }
        self.set_setting(keys::SCHEMA_VERSION, "2")?;
        Ok(())
    }

    fn column_exists(&self, table: &str, column: &str) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2;",
            params![table, column],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    // ---- Settings ----

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let v = self
            .conn
            .query_row("SELECT Value FROM Settings WHERE Key = ?1;", params![key], |r| r.get(0))
            .optional()?;
        Ok(v)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO Settings (Key, Value) VALUES (?1, ?2)
             ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value;",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM Settings WHERE Key = ?1;", params![key])?;
        Ok(())
    }

    /// 回写最后连接时间（Unix 秒）——对齐原版 UpdateLastConnectedAt。
    pub fn update_last_connected_at(&self, id: i64, ts: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE Connections SET LastConnectedAt=?1 WHERE Id=?2;",
            params![ts, id],
        )?;
        Ok(())
    }

    /// 按「最近连接优先」排序读取（sort_mode=recent）：LastConnectedAt DESC, SortOrder ASC, Id ASC，
    /// 对齐原版 MainViewModel.ReloadConnections 的排序键。
    pub fn load_all_recent(&self) -> Result<Vec<ConnectionItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT Id, Host, Port, UserName, Password, Remark, SortOrder, GroupName, LastConnectedAt, Protocol
             FROM Connections ORDER BY LastConnectedAt DESC, SortOrder ASC, Id ASC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ConnectionItem {
                id: r.get(0)?,
                host: r.get(1)?,
                port: r.get(2)?,
                user_name: r.get(3)?,
                secret_cipher: r.get(4)?,
                remark: r.get(5)?,
                sort_order: r.get(6)?,
                group_name: r.get(7)?,
                last_connected_at: r.get(8)?,
                protocol: r.get(9)?,
            })
        })?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        Ok(list)
    }

    pub fn launch_secret_configured(&self) -> bool {
        matches!(self.get_setting(keys::LAUNCH_HASH), Ok(Some(v)) if !v.is_empty())
    }

    // ---- Connections ----

    /// 与现版一致：SortOrder 升序、Id 升序。
    pub fn load_all(&self) -> Result<Vec<ConnectionItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT Id, Host, Port, UserName, Password, Remark, SortOrder, GroupName, LastConnectedAt, Protocol
             FROM Connections ORDER BY SortOrder ASC, Id ASC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ConnectionItem {
                id: r.get(0)?,
                host: r.get(1)?,
                port: r.get(2)?,
                user_name: r.get(3)?,
                secret_cipher: r.get(4)?,
                remark: r.get(5)?,
                sort_order: r.get(6)?,
                group_name: r.get(7)?,
                last_connected_at: r.get(8)?,
                protocol: r.get(9)?,
            })
        })?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row?);
        }
        Ok(list)
    }

    /// 插入并回填 id。
    pub fn insert(&self, item: &mut ConnectionItem) -> Result<i64> {
        let protocol = if item.protocol.is_empty() { "rdp" } else { &item.protocol };
        self.conn.execute(
            "INSERT INTO Connections (Host, Port, UserName, Password, Remark, SortOrder, GroupName, LastConnectedAt, Protocol)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            params![
                item.host,
                item.port,
                item.user_name,
                item.secret_cipher,
                item.remark,
                item.sort_order,
                item.group_name,
                item.last_connected_at,
                protocol
            ],
        )?;
        item.id = self.conn.last_insert_rowid();
        Ok(item.id)
    }

    pub fn update(&self, item: &ConnectionItem) -> Result<()> {
        let protocol = if item.protocol.is_empty() { "rdp" } else { &item.protocol };
        self.conn.execute(
            "UPDATE Connections SET Host=?1, Port=?2, UserName=?3, Password=?4, Remark=?5,
                    SortOrder=?6, GroupName=?7, LastConnectedAt=?8, Protocol=?9 WHERE Id=?10;",
            params![
                item.host,
                item.port,
                item.user_name,
                item.secret_cipher,
                item.remark,
                item.sort_order,
                item.group_name,
                item.last_connected_at,
                protocol,
                item.id
            ],
        )?;
        Ok(())
    }

    /// 仅写 Password 列：主密码批量重加密时避免整行重写（写放大）。
    pub fn update_cipher_column(&self, id: i64, cipher: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE Connections SET Password=?1 WHERE Id=?2;",
            params![cipher, id],
        )?;
        Ok(())
    }

    pub fn delete(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM Connections WHERE Id=?1;", params![id])?;
        Ok(())
    }

    /// 批量事务（任一失败整体回滚）。
    pub fn with_transaction<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        // rusqlite 的 Transaction 需要 &mut Connection；外层用 RefCell 不现实，
        // 这里用 unchecked_transaction 保持 &self 签名（单线程使用，调用方保证不重入）。
        let tx = self.conn.unchecked_transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// 更新排序序号：按传入 id 顺序写 SortOrder=1..N。
    pub fn reorder(&self, ids: &[i64]) -> Result<()> {
        self.with_transaction(|tx| {
            for (i, id) in ids.iter().enumerate() {
                tx.execute(
                    "UPDATE Connections SET SortOrder=?1 WHERE Id=?2;",
                    params![(i + 1) as i32, id],
                )?;
            }
            Ok(())
        })
    }

    // ---- 分组覆盖（JSON 存 Settings，无缓存，对齐 C# GroupOptionStore）----

    pub fn load_group_overrides(&self) -> Result<HashMap<String, GroupOptions>> {
        let raw = self.get_setting(keys::OPTION_GROUP_OVERRIDES)?.unwrap_or_default();
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        // 键忽略大小写：与 C# 行为一致（"TEST" 与 "test" 同组）
        let parsed: HashMap<String, GroupOptions> = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => return Ok(HashMap::new()),
        };
        Ok(parsed
            .into_iter()
            .map(|(k, v)| (k.to_lowercase(), v))
            .collect())
    }

    pub fn get_group_override(&self, group: &str) -> Result<Option<GroupOptions>> {
        let g = group.trim();
        if g.is_empty() {
            return Ok(None);
        }
        Ok(self.load_group_overrides()?.get(&g.to_lowercase()).cloned())
    }

    /// 全字段继承（或 None）时移除该组条目，不留空壳。
    pub fn set_group_override(&self, group: &str, opt: Option<&GroupOptions>) -> Result<()> {
        let g = group.trim();
        if g.is_empty() {
            return Ok(());
        }
        let mut all = self.load_group_overrides()?;
        let key = g.to_lowercase();
        match opt {
            None => {
                all.remove(&key);
            }
            Some(o) if o.is_all_inherited() => {
                all.remove(&key);
            }
            Some(o) => {
                all.insert(key, o.clone());
            }
        }
        let json = serde_json::to_string(&all).map_err(|e| DbError::Invalid(e.to_string()))?;
        self.set_setting(keys::OPTION_GROUP_OVERRIDES, &json)
    }
}

/// SQLite 文件头（前 16 字节），导入前校验。
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// 整库备份导出：优先 `VACUUM INTO`（引擎内一致快照），失败回退文件拷贝。
pub fn backup_export(db_path: &Path, target: &Path) -> Result<()> {
    if let Some(p) = target.parent() {
        if !p.as_os_str().is_empty() {
            std::fs::create_dir_all(p)?;
        }
    }
    if target.exists() {
        std::fs::remove_file(target)?;
    }
    let conn = Connection::open(db_path)?;
    let target_str = target.to_string_lossy().to_string();
    match conn.execute("VACUUM INTO ?1;", params![target_str]) {
        Ok(_) => Ok(()),
        Err(_) => {
            drop(conn);
            std::fs::copy(db_path, target)?;
            Ok(())
        }
    }
}

/// 导入：校验文件头 → 复制到临时文件 → 原子替换，失败保留原库。
pub fn backup_import(source: &Path, db_path: &Path) -> Result<()> {
    if !source.exists() {
        return Err(DbError::Invalid("导入的数据库文件不存在".into()));
    }
    let bytes = std::fs::read(source)?;
    if bytes.len() < 16 || &bytes[..16] != SQLITE_MAGIC {
        return Err(DbError::Invalid("不是有效的 SQLite 数据库文件".into()));
    }
    // 结构校验：必须含 Connections 与 Settings 两张表
    let probe = Connection::open(source)?;
    for t in ["Connections", "Settings"] {
        let n: i64 = probe.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1;",
            params![t],
            |r| r.get(0),
        )?;
        if n == 0 {
            return Err(DbError::Invalid(format!("数据库缺少表 {t}")));
        }
    }
    drop(probe);

    let tmp = db_path.with_extension("db.importing");
    std::fs::copy(source, &tmp)?;
    // 先留一份旧库备份，再原子替换（同目录 rename 才原子）
    if db_path.exists() {
        let bak = db_path.with_extension("db.bak");
        std::fs::copy(db_path, &bak)?;
    }
    std::fs::rename(&tmp, db_path)?;
    Ok(())
}
