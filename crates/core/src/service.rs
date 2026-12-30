//! 业务门面（对应 C# CryptoService 的实例状态 + MainViewModel 的 CRUD/校验语义）。
//!
//! 关键不变量（逐条对齐现版）：
//! - 主密码领口令「未解锁」时 M1$ 密文不可解 → 批量重加密路径必须先 TryDecrypt 全通过，失败即整批中止（不用空串覆盖）。
//! - 删除主密码 = 回退到本机密文形态（Win: D1$ / Linux: L1$）。
//! - 空密文视为「本就没有密码」，解密返回空串且视为成功。

use crate::crypto::{
    self, aes_gcm_decrypt, aes_gcm_encrypt, constant_time_eq, derive_key, split_cipher, CipherShape,
    CryptoError, LocalProtector, Result as CryptoResult, PREFIX_LOCAL, PREFIX_MASTER,
};
use crate::db::{keys, DbError, Database};
use crate::model::{ConnectionItem, GroupOptions};

#[derive(Debug)]
pub enum ServiceError {
    Db(DbError),
    Crypto(CryptoError),
    Invalid(String),
    /// 目标资源不存在（HTTP 层映射为 404）。
    NotFound(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Db(e) => write!(f, "{e}"),
            ServiceError::Crypto(e) => write!(f, "{e}"),
            ServiceError::Invalid(m) => write!(f, "{m}"),
            ServiceError::NotFound(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<DbError> for ServiceError {
    fn from(e: DbError) -> Self {
        ServiceError::Db(e)
    }
}
impl From<CryptoError> for ServiceError {
    fn from(e: CryptoError) -> Self {
        ServiceError::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, ServiceError>;

/// 输入长度上限（与现版 ConnectionFormResult 一致）。
pub const MAX_HOST_LEN: usize = 255;
pub const MAX_USER_LEN: usize = 128;
pub const MAX_PASSWORD_LEN: usize = 1024;
pub const MAX_REMARK_LEN: usize = 2000;
pub const MAX_GROUP_LEN: usize = 64;

/// 新增/编辑连接的表单（明文密码进、密文落库）。
#[derive(Debug, Clone, Default)]
pub struct ConnectionForm {
    pub host: String,
    pub port: i32,
    pub user_name: String,
    /// 明文；空串 = 编辑时保留原密文 / 新增时无密码。
    pub secret: String,
    pub remark: String,
    pub group_name: String,
}

impl ConnectionForm {
    pub fn validate(&self) -> Result<()> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err(ServiceError::Invalid("主机不能为空".into()));
        }
        if self.host.chars().count() > MAX_HOST_LEN {
            return Err(ServiceError::Invalid(format!("主机超长（上限 {MAX_HOST_LEN}）")));
        }
        if !(1..=65535).contains(&self.port) {
            return Err(ServiceError::Invalid("端口范围必须在 1 到 65535 之间".into()));
        }
        if self.user_name.chars().count() > MAX_USER_LEN {
            return Err(ServiceError::Invalid(format!("用户名超长（上限 {MAX_USER_LEN}）")));
        }
        if self.secret.chars().count() > MAX_PASSWORD_LEN {
            return Err(ServiceError::Invalid(format!("密码超长（上限 {MAX_PASSWORD_LEN}）")));
        }
        if self.remark.chars().count() > MAX_REMARK_LEN {
            return Err(ServiceError::Invalid(format!("备注超长（上限 {MAX_REMARK_LEN}）")));
        }
        if self.group_name.chars().count() > MAX_GROUP_LEN {
            return Err(ServiceError::Invalid(format!("分组名超长（上限 {MAX_GROUP_LEN}）")));
        }
        Ok(())
    }
}

pub struct Repo {
    pub db: Database,
    /// 主密码解锁后的密钥；None = 未解锁 / 未配置主密码。
    pub(crate) master_key: Option<[u8; 32]>,
    pub(crate) launch_unlocked: bool,
    /// 本机加密通道：Win = DPAPI(D1$)，Linux = machine-id(L1$)。
    protector: Box<dyn LocalProtector + Send + Sync>,
}

impl Repo {
    pub fn new(db: Database, protector: Box<dyn LocalProtector + Send + Sync>) -> Self {
        Self {
            db,
            master_key: None,
            launch_unlocked: false,
            protector,
        }
    }

    /// 丢弃主密码密钥（锁定）。
    pub fn lock(&mut self) {
        self.master_key = None;
    }

    pub fn has_master_key(&self) -> bool {
        self.master_key.is_some()
    }

    pub fn is_master_configured(&self) -> bool {
        self.db
            .get_setting(keys::MASTER_KEY_VERIFIER)
            .ok()
            .flatten()
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    /// 解锁主密码：PBKDF2 派生 → 解密 verifier → 必须等于 "OK"。
    pub fn unlock_master(&mut self, master_pw: &str) -> bool {
        let salt_b64 = self.db.get_setting(keys::MASTER_KEY_SALT).ok().flatten();
        let verifier = self.db.get_setting(keys::MASTER_KEY_VERIFIER).ok().flatten();
        let (Some(salt_b64), Some(verifier)) = (salt_b64, verifier) else {
            return false;
        };
        if salt_b64.is_empty() || verifier.is_empty() {
            return false;
        }
        let Ok(salt) = crypto::b64_decode(&salt_b64) else {
            return false;
        };
        let key = derive_key(master_pw, &salt);
        match aes_gcm_decrypt(&verifier, &key) {
            Ok(plain) => {
                if plain == "OK" {
                    self.master_key = Some(key);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    /// 设置/修改主密码：全量重加密所有条目，事务内完成，失败回滚（不写任何东西）。
    pub fn set_master_secret(&mut self, new_pw: &str) -> Result<usize> {
        let items = self.db.load_all()?;
        let source = self.collect_decryptable(&items)?;
        let salt: [u8; 16] = crypto::random_bytes_16();
        let key = derive_key(new_pw, &salt);
        let verifier_plain = aes_gcm_encrypt("OK", &key)?;
        let salt_b64 = crypto::b64_encode(&salt);

        let mut new_ciphers = Vec::with_capacity(source.len());
        for (item, plain) in &source {
            new_ciphers.push((item.id, format!("{PREFIX_MASTER}{}", aes_gcm_encrypt(plain, &key)?)));
        }

        // 预演全部成功后再落库：先删旧设置再写新（事务语义由 db.with_transaction 保证）
        self.db.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?1, ?2)
                 ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value;",
                rusqlite::params![keys::MASTER_KEY_SALT, salt_b64],
            )?;
            tx.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?1, ?2)
                 ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value;",
                rusqlite::params![keys::MASTER_KEY_VERIFIER, verifier_plain],
            )?;
            for (id, cipher) in &new_ciphers {
                tx.execute(
                    "UPDATE Connections SET Password=?1 WHERE Id=?2;",
                    rusqlite::params![cipher, id],
                )?;
            }
            Ok(())
        })?;
        self.master_key = Some(key);
        Ok(new_ciphers.len())
    }

    /// 移除主密码：回退为本机密文（D1$/L1$），事务内完成。
    pub fn remove_master_secret(&mut self) -> Result<usize> {
        if self.master_key.is_none() {
            return Err(ServiceError::Invalid("请先解锁。".into()));
        }
        let items = self.db.load_all()?;
        let source = self.collect_decryptable(&items)?;
        let prefix = self.protector.prefix();
        let mut new_ciphers = Vec::with_capacity(source.len());
        for (item, plain) in &source {
            new_ciphers.push((item.id, format!("{prefix}{}", self.protector.protect(plain)?)));
        }
        self.db.with_transaction(|tx| {
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::MASTER_KEY_SALT])?;
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::MASTER_KEY_VERIFIER])?;
            for (id, cipher) in &new_ciphers {
                tx.execute(
                    "UPDATE Connections SET Password=?1 WHERE Id=?2;",
                    rusqlite::params![cipher, id],
                )?;
            }
            Ok(())
        })?;
        self.master_key = None;
        Ok(new_ciphers.len())
    }

    /// 逐条试解；任何一条失败 → 整批中止（返回带失败主机名的错误，不做任何修改）。
    fn collect_decryptable(&self, items: &[ConnectionItem]) -> Result<Vec<(ConnectionItem, String)>> {
        let mut ok = Vec::new();
        let mut failed = Vec::new();
        for it in items {
            match self.try_decrypt(&it.secret_cipher) {
                Ok(plain) => ok.push((it.clone(), plain)),
                Err(_) => failed.push(it.host.clone()),
            }
        }
        if !failed.is_empty() {
            let shown: Vec<String> = failed.iter().take(5).cloned().collect();
            let suffix = if failed.len() > 5 { " 等" } else { "" };
            return Err(ServiceError::Invalid(format!(
                "有 {} 条记录无法解密，操作已取消（未做任何修改）：{}{}。常见原因：主密码已变更，或连接密码是在其他电脑、其他 Windows 用户下保存的。",
                failed.len(),
                shown.join("、"),
                suffix
            )));
        }
        Ok(ok)
    }

    /// 加密明文 → 密文（有主密码密钥用 M1$，否则本机前缀）。
    pub fn encrypt(&self, plain: &str) -> CryptoResult<String> {
        if plain.is_empty() {
            return Ok(String::new());
        }
        if let Some(key) = &self.master_key {
            return Ok(format!("{PREFIX_MASTER}{}", aes_gcm_encrypt(plain, key)?));
        }
        Ok(format!("{}{}", self.protector.prefix(), self.protector.protect(plain)?))
    }

    /// 可失败语义的解密：空串 → Ok("")；未知/解不开 → Err。
    pub fn try_decrypt(&self, cipher: &str) -> CryptoResult<String> {
        if cipher.is_empty() {
            return Ok(String::new());
        }
        match split_cipher(cipher) {
            CipherShape::Master(body) => {
                let key = self.master_key.as_ref().ok_or(CryptoError::Locked)?;
                aes_gcm_decrypt(&body, key)
            }
            CipherShape::Local(body) => {
                if self.protector.prefix() == PREFIX_LOCAL {
                    self.protector.unprotect(&body)
                } else {
                    Err(CryptoError::Platform("L1$ 密文只能在本机(Linux)解密".into()))
                }
            }
            CipherShape::Dpapi(body) => self.protector.unprotect(&body),
        }
    }

    // ---- 连接 CRUD ----

    /// 列表：按 `options.sort_mode` 决定排序（manual=SortOrder，recent=LastConnectedAt DESC）。
    /// 对齐原版 MainViewModel.ReloadConnections：recent 时忽略 SortOrder 的人工顺序。
    pub fn list_connections(&self) -> Result<Vec<ConnectionItem>> {
        let recent = self
            .get_setting(keys::OPTION_SORT_MODE)?
            .map(|v| v.eq_ignore_ascii_case("recent"))
            .unwrap_or(false);
        if recent {
            Ok(self.db.load_all_recent()?)
        } else {
            Ok(self.db.load_all()?)
        }
    }

    /// 导入备份：整库替换后丢弃会话级的解锁态。
    /// - 主密码解锁态清空（导入的库可能换了主密码/无主密码）；
    /// - 启动密码门禁态重置为「按新库判定」（新库配置了启动密码 → 需要重新解锁）。
    ///
    /// 返回值是导入后的连接条数，供调用方回显。
    pub fn import_backup(&mut self, source: &std::path::Path) -> Result<usize> {
        self.db.replace_from_backup(source)?;
        self.master_key = None;
        self.launch_unlocked = !self.launch_secret_configured();
        let n = self.db.load_all()?.len();
        Ok(n)
    }

    /// 回写「最近连接时间」（连接成功发起后调用）。
    pub fn touch_last_connected(&self, id: i64, now_unix: i64) -> Result<()> {
        self.db.update_last_connected_at(id, now_unix)?;
        Ok(())
    }

    /// 清理某主机的系统凭据（原版「修复凭证」：下次连接重新写入）。
    /// 平台由 `LocalProtector` 之外的 cred 模块处理；此处仅返回是否支持。
    pub fn repair_credential(&self, host: &str) -> bool {
        crate::platform::clear_os_credential(host)
    }

    /// 已配置主密码但本会话未解锁时，禁止把新密码以本机 D1$/L1$ 密文落库：
    /// 否则这条密文换机后拿主密码也解不开（原版隐式回退 DPAPI 的隐患在此收口）。
    fn ensure_encrypt_allowed(&self, new_secret: &str) -> Result<()> {
        if !new_secret.is_empty() && self.is_master_configured() && self.master_key.is_none() {
            return Err(ServiceError::Invalid(
                "已配置主密码但未解锁：请先点右上角「解锁」输入主密码，再保存密码（避免密文退回本机绑定）。".into(),
            ));
        }
        Ok(())
    }

    pub fn create_connection(&self, form: &ConnectionForm) -> Result<ConnectionItem> {
        form.validate()?;
        self.ensure_encrypt_allowed(&form.secret)?;
        let cipher = self.encrypt(&form.secret)?;
        let mut item = ConnectionItem {
            host: form.host.trim().to_string(),
            port: form.port,
            user_name: form.user_name.trim().to_string(),
            secret_cipher: cipher,
            remark: form.remark.clone(),
            group_name: form.group_name.trim().to_string(),
            ..Default::default()
        };
        // 新记录追加到末尾
        item.sort_order = self.db.max_sort_order()?.saturating_add(1);
        self.db.insert(&mut item)?;
        Ok(item)
    }

    /// 更新：form.secret 为空 = 保留原密文（编辑界面不回显密码）。
    pub fn update_connection(&self, id: i64, form: &ConnectionForm) -> Result<ConnectionItem> {
        form.validate()?;
        let existing = self
            .db
            .get_by_id(id)?
            .ok_or_else(|| ServiceError::NotFound(format!("连接 {id} 不存在")))?;
        let cipher = if form.secret.is_empty() {
            existing.secret_cipher
        } else {
            self.ensure_encrypt_allowed(&form.secret)?;
            self.encrypt(&form.secret)?
        };
        let updated = ConnectionItem {
            id,
            host: form.host.trim().to_string(),
            port: form.port,
            user_name: form.user_name.trim().to_string(),
            secret_cipher: cipher,
            remark: form.remark.clone(),
            group_name: form.group_name.trim().to_string(),
            ..existing
        };
        self.db.update(&updated)?;
        Ok(updated)
    }

    pub fn delete_connection(&self, id: i64) -> Result<()> {
        Ok(self.db.delete(id)?)
    }

    /// 重排：传入 id 必须全部存在、互不重复。
    /// 只重排传入的子集（部分可见列表拖拽，如筛选后拖动）不会把其他记录的 SortOrder 改成重复值：
    /// 先在事务内把它们按目标顺序排到前列（1..k），未出现在 ids 里的其余记录保持相对顺序顺延。
    pub fn reorder(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != ids.len() {
            return Err(ServiceError::Invalid("排序列表包含重复 id".into()));
        }
        let existing = self.db.all_ids()?;
        if let Some(bad) = ids.iter().find(|id| !existing.contains(id)) {
            return Err(ServiceError::Invalid(format!("排序包含不存在的连接 {bad}")));
        }
        // 保持「未出现在 ids 里的记录」在原全局位置不动，只重排 ids 所占的位置：
        // 这样筛选后拖动可见行不会把其他行挤到顶部或打乱相对位置。
        let id_set: std::collections::HashSet<i64> = ids.iter().copied().collect();

        let mut positions = Vec::with_capacity(ids.len());
        for (pos, id) in existing.iter().enumerate() {
            if id_set.contains(id) {
                positions.push(pos);
            }
        }
        let mut merged = existing.clone();
        for (k, &pos) in positions.iter().enumerate() {
            if k < ids.len() {
                merged[pos] = ids[k];
            }
        }
        Ok(self.db.reorder(&merged)?)
    }

    /// 取连接明文凭据（供拉起 RDP 后端时写凭据存储，不进命令行）。
    pub fn connection_credentials(&self, id: i64) -> Result<(ConnectionItem, String)> {
        let item = self
            .db
            .get_by_id(id)?
            .ok_or_else(|| ServiceError::NotFound(format!("连接 {id} 不存在")))?;
        let plain = self.try_decrypt(&item.secret_cipher)?;
        Ok((item, plain))
    }

    // ---- 设置与分组覆盖 ----

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self.db.get_setting(key)?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        // 只允许显式白名单键，防止 API 写入任意内部键（如 master.key.*）
        const ALLOWED: &[&str] = &[
            keys::OPTION_RESOLUTION,
            keys::OPTION_REDIRECT_DRIVE,
            keys::OPTION_LOCAL_DRIVE_LETTER,
            keys::OPTION_FORCE_CONSOLE,
            keys::OPTION_REDIRECT_CLIPBOARD,
            keys::OPTION_SORT_MODE,
        ];
        if !ALLOWED.contains(&key) {
            return Err(ServiceError::Invalid(format!("不允许写入设置键 {key}")));
        }
        Ok(self.db.set_setting(key, value)?)
    }

    pub fn group_override(&self, group: &str) -> Result<Option<GroupOptions>> {
        Ok(self.db.get_group_override(group)?)
    }

    pub fn set_group_override(&self, group: &str, opt: Option<&GroupOptions>) -> Result<()> {
        Ok(self.db.set_group_override(group, opt)?)
    }
}

/// 常量时间比较（给服务层做会话 token 比对）。
pub fn token_eq(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}
