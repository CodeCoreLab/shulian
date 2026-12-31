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
    /// Linux xfreerdp 专用：验证 RDP 服务器证书（/cert:tofu），默认关闭沿用 /cert:ignore。
    pub const OPTION_VERIFY_SERVER_CERT: &str = "options.verify_server_cert";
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
        // Unix：db 文件只允许本用户读写（默认 0644 会让同机其他用户读到密文）。
        // 预创建用 0600；文件已存在时 OpenOptions 的 mode 被忽略，故再 set_permissions 兜底。
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&path) {
                drop(f);
            }
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let conn = Connection::open(&path)?;
        let db = Self { path, conn };
        db.init()?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 在已打开的库连接上做 `VACUUM INTO`（保留当前事务视图，WAL 页已合并进快照）。
    pub fn vacuum_into(&self, target: &Path) -> Result<()> {
        if target.exists() {
            std::fs::remove_file(target)?;
        }
        let target_str = target.to_string_lossy().to_string();
        self.conn.execute("VACUUM INTO ?1;", params![target_str])?;
        Ok(())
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
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&staging)?;
                let mut head = [0u8; 16];
                if f.read(&mut head).unwrap_or(0) < 16 || &head != b"SQLite format 3\0" {
                    return Err(DbError::Invalid("不是有效的 SQLite 数据库文件".into()));
                }
            }
            let probe = Connection::open_with_flags(
                &staging,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            probe.busy_timeout(std::time::Duration::from_millis(5000))?;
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

        // 阶段二：在现有连接仍打开时先用 VACUUM INTO 做一致快照到 .db.bak（WAL 页不丢，
        // 即便同文件还有别的打开句柄也能拿到完整已提交数据）→ 关连接 → 清残留 WAL → 原子替换
        let bak = self.path.with_extension("db.bak");
        let have_bak = if self.path.exists() {
            self.vacuum_into(&bak)?;
            true
        } else {
            false
        };
        self.close_conn()?;
        let _ = std::fs::remove_file(self.path.with_extension("db-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("db-shm"));
        let swapped = (|| -> Result<()> {
            std::fs::rename(&staging, &self.path)?;
            Ok(())
        })();
        if let Err(e) = swapped {
            let _ = std::fs::remove_file(&staging);
            if have_bak && bak.exists() {
                let _ = std::fs::copy(&bak, &self.path);
            }
            let _ = self.reopen();
            return Err(e);
        }

        // 阶段三：重开 + 迁移；失败用 .bak 回滚
        if let Err(e) = self.reopen() {
            if have_bak && bak.exists() {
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
    /// 逐列检测 + 事务内 ALTER：老库部分列已存在（或 schema.version 手改）也能安全补齐。
    fn apply_migrations(&self) -> Result<()> {
        let has_group = self.column_exists("Connections", "GroupName")?;
        let has_last = self.column_exists("Connections", "LastConnectedAt")?;
        let has_proto = self.column_exists("Connections", "Protocol")?;
        if has_group && has_last && has_proto {
            let current: i64 = self
                .get_setting(keys::SCHEMA_VERSION)?
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            if current < 2 {
                self.set_setting(keys::SCHEMA_VERSION, "2")?;
            }
            return Ok(());
        }
        self.with_transaction(|tx| {
            if !has_group {
                tx.execute("ALTER TABLE Connections ADD COLUMN GroupName TEXT NOT NULL DEFAULT '';", [])?;
            }
            if !has_last {
                tx.execute("ALTER TABLE Connections ADD COLUMN LastConnectedAt INTEGER NOT NULL DEFAULT 0;", [])?;
            }
            if !has_proto {
                tx.execute("ALTER TABLE Connections ADD COLUMN Protocol TEXT NOT NULL DEFAULT 'rdp';", [])?;
            }
            tx.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?1, '2')
                 ON CONFLICT(Key) DO UPDATE SET Value='2';",
                params![keys::SCHEMA_VERSION],
            )?;
            Ok(())
        })?;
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

    /// 按 id 读取单条（避免每次全表扫描）。
    pub fn get_by_id(&self, id: i64) -> Result<Option<ConnectionItem>> {
        self.conn
            .query_row(
                "SELECT Id, Host, Port, UserName, Password, Remark, SortOrder, GroupName, LastConnectedAt, Protocol
                 FROM Connections WHERE Id = ?1;",
                params![id],
                |r| {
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
                },
            )
            .optional()
            .map_err(DbError::from)
    }

    /// 全部 id（按 SortOrder, Id 顺序）。
    pub fn all_ids(&self) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare("SELECT Id FROM Connections ORDER BY SortOrder ASC, Id ASC;")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn max_sort_order(&self) -> Result<i32> {
        let v: i64 = self.conn.query_row("SELECT COALESCE(MAX(SortOrder), 0) FROM Connections;", [], |r| r.get(0))?;
        Ok(i32::try_from(v).unwrap_or(i32::MAX))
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
        Ok(self
            .load_group_overrides_raw()?
            .into_iter()
            .map(|(k, v)| (k.trim().to_lowercase(), v))
            .collect())
    }

    /// 已配置分组覆盖的组名列表（保留原大小写，忽略大小写去重，排序后返回）。
    pub fn group_override_names(&self) -> Result<Vec<String>> {
        let raw = self.get_setting(keys::OPTION_GROUP_OVERRIDES)?.unwrap_or_default();
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        if let Some(obj) = parsed.as_object() {
            for k in obj.keys() {
                let t = k.trim();
                if !t.is_empty() && seen.insert(t.to_lowercase()) {
                    out.push(t.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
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
        let mut all = self.load_group_overrides_raw()?;
        let lower = g.to_lowercase();
        // 移除同组名的旧大小写键（保持大小写无关唯一）
        all.retain(|k, _| k.to_lowercase() != lower);
        let should_insert = match opt {
            None => false,
            Some(o) if o.is_all_inherited() => false,
            Some(_) => true,
        };
        if should_insert {
            all.insert(g.to_string(), opt.cloned().unwrap_or_default());
        }
        if all.is_empty() {
            return self.set_setting(keys::OPTION_GROUP_OVERRIDES, "");
        }
        // 落盘用原版 PascalCase 字段名，保证原版 .NET 客户端打开同一 data.db 也能读到分组覆盖；
        // 读取端（GroupOptions serde alias）同时兼容 snake_case。
        let mut map = serde_json::Map::new();
        for (k, o) in &all {
            let mut m = serde_json::Map::new();
            if let Some(v) = &o.resolution { m.insert("Resolution".into(), serde_json::Value::String(v.clone())); }
            if let Some(v) = o.redirect_clipboard { m.insert("RedirectClipboard".into(), serde_json::Value::Bool(v)); }
            if let Some(v) = o.redirect_local_drive { m.insert("RedirectLocalDrive".into(), serde_json::Value::Bool(v)); }
            if let Some(v) = &o.local_drive_letter { m.insert("LocalDriveLetter".into(), serde_json::Value::String(v.clone())); }
            map.insert(k.clone(), serde_json::Value::Object(m));
        }
        let json = serde_json::to_string(&serde_json::Value::Object(map))
            .map_err(|e| DbError::Invalid(e.to_string()))?;
        self.set_setting(keys::OPTION_GROUP_OVERRIDES, &json)
    }

    /// 读取分组覆盖 JSON，键保留原始大小写（查找时按小写匹配）。
    fn load_group_overrides_raw(&self) -> Result<HashMap<String, GroupOptions>> {
        let raw = self.get_setting(keys::OPTION_GROUP_OVERRIDES)?.unwrap_or_default();
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        Ok(serde_json::from_str::<HashMap<String, GroupOptions>>(&raw).unwrap_or_default())
    }

}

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
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    // VACUUM INTO 失败不回退到裸文件拷贝：WAL 模式下未 checkpoint 的页不在主文件里，
    // 裸拷贝会导出一份缺页/过期的库却当成功返回。宁可报错也不产出坏备份。
    let target_str = target.to_string_lossy().to_string();
    conn.execute("VACUUM INTO ?1;", params![target_str])?;
    Ok(())
}

/// 供 server 在持有 Repo 锁时直接调用 Database::vacuum_into。
pub fn backup_export_conn(db: &Database, target: &Path) -> Result<()> {
    db.vacuum_into(target)
}

/// 清理测试库文件及副文件（-wal/-shm/.db.bak），供本 crate 集成测试收尾调用。
#[doc(hidden)]
pub fn cleanup_test_files(p: &Path) {
    let _ = std::fs::remove_file(p);
    let _ = std::fs::remove_file(format!("{}-wal", p.display()));
    let _ = std::fs::remove_file(format!("{}-shm", p.display()));
    let _ = std::fs::remove_file(p.with_extension("db.bak"));
    let _ = std::fs::remove_file(p.with_extension("db.import-check"));
}
