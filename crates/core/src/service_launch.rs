//! 启动密码门禁（对应 C# MainWindow.TryLogin / SetLaunchPasswordWindow）。
//!
//! 语义逐条对齐现版：
//! - 键：`keys::LAUNCH_HASH` / `LAUNCH_SALT` / `LAUNCH_FAIL_COUNT` / `LAUNCH_LOCKED_UNTIL`（db.rs 定义，与现版字面量一致）
//! - 校验：`PBKDF2-HMAC-SHA256(input, salt16, 200k, 32)` 常量时间比较
//! - 锁定：连续 5 次失败触发 `min(60, 1 * (failures / 5))` 分钟锁定；计数与截止时间**落库**，
//!   关掉进程重开不能绕过
//! - 锁定期间即使密码正确也拒绝（现版 TryLogin 先判锁再验密码）

use crate::crypto;
use crate::db::keys;
use crate::service::{Repo, Result, ServiceError, MAX_PASSWORD_LEN};

/// 连续失败多少次触发锁定（现版 MaxFailures = 5）。
pub const LAUNCH_MAX_FAILURES: u32 = 5;
/// 锁定时长基数（分钟）；锁定分钟 = min(60, 基数 * (failures / MaxFailures))。
pub const LAUNCH_BASE_LOCK_MINUTES: u32 = 1;
/// 失败计数封顶：避免长期失败把计数滚大（锁定仍然封顶 60 分钟）。
const LAUNCH_FAIL_COUNT_CAP: u32 = 1000;

/// 启动密码校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchUnlock {
    /// 通过（置会话解锁态、清失败计数）。
    Ok,
    /// 密码错误，还能再试 `remaining` 次。
    Wrong { remaining: u32 },
    /// 处于锁定态，剩余 `seconds` 秒。
    Locked { seconds: u64 },
    /// 未配置启动密码（无需解锁）。
    NotConfigured,
}

/// 锁定时长（分钟）：`min(60, 1 * (failures / 5))`。用 u64 计算避免计数放大时 u32 乘法溢出。
pub fn lock_minutes_for(failures: u32) -> u32 {
    let m = u64::from(LAUNCH_BASE_LOCK_MINUTES) * (u64::from(failures) / u64::from(LAUNCH_MAX_FAILURES));
    m.min(60) as u32
}

impl Repo {
    /// 是否已配置启动密码（Settings 同时有非空 hash 与 salt，对齐 C# HasLaunchPassword）。
    pub fn launch_secret_configured(&self) -> bool {
        let h = self.db.get_setting(keys::LAUNCH_HASH).ok().flatten().unwrap_or_default();
        let s = self.db.get_setting(keys::LAUNCH_SALT).ok().flatten().unwrap_or_default();
        !h.is_empty() && !s.is_empty()
    }

    /// 门禁是否放行：未配置启动密码，或本次会话已通过校验。
    pub fn launch_gate_open(&self) -> bool {
        !self.launch_secret_configured() || self.launch_unlocked
    }

    /// 锁定剩余秒数（0 = 未锁定）。按 Unix 秒比较，与现版 GetLockRemainingSeconds 一致。
    pub fn launch_locked_remaining(&self, now_unix: i64) -> u64 {
        let raw = self
            .db
            .get_setting(keys::LAUNCH_LOCKED_UNTIL)
            .ok()
            .flatten()
            .unwrap_or_default();
        match raw.parse::<i64>() {
            Ok(until) if until > now_unix => (until - now_unix) as u64,
            _ => 0,
        }
    }

    fn launch_fail_count(&self) -> u32 {
        self.db
            .get_setting(keys::LAUNCH_FAIL_COUNT)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
    }

    fn reset_launch_failures(&self) {
        let _ = self.db.delete_setting(keys::LAUNCH_FAIL_COUNT);
        let _ = self.db.delete_setting(keys::LAUNCH_LOCKED_UNTIL);
    }

    /// 校验启动密码（带持久化锁定策略）。`now_unix` 由调用方传入，便于测试固定时间。
    pub fn unlock_launch(&mut self, input: &str, now_unix: i64) -> LaunchUnlock {
        if !self.launch_secret_configured() {
            self.launch_unlocked = true;
            return LaunchUnlock::NotConfigured;
        }
        let remain = self.launch_locked_remaining(now_unix);
        if remain > 0 {
            return LaunchUnlock::Locked { seconds: remain };
        }
        let hash = self.db.get_setting(keys::LAUNCH_HASH).ok().flatten().unwrap_or_default();
        let salt = self.db.get_setting(keys::LAUNCH_SALT).ok().flatten().unwrap_or_default();
        if crypto::verify_launch_secret(input, &hash, &salt) {
            self.reset_launch_failures();
            self.launch_unlocked = true;
            return LaunchUnlock::Ok;
        }
        let failures = (self.launch_fail_count() + 1).min(LAUNCH_FAIL_COUNT_CAP);
        let _ = self.db.set_setting(keys::LAUNCH_FAIL_COUNT, &failures.to_string());
        if failures >= LAUNCH_MAX_FAILURES {
            let lock_minutes = lock_minutes_for(failures);
            let until = now_unix + i64::from(lock_minutes) * 60;
            let _ = self.db.set_setting(keys::LAUNCH_LOCKED_UNTIL, &until.to_string());
            return LaunchUnlock::Locked {
                seconds: u64::from(lock_minutes) * 60,
            };
        }
        LaunchUnlock::Wrong {
            remaining: LAUNCH_MAX_FAILURES - failures,
        }
    }

    /// 设置/修改启动密码。已配置时必须给对旧密码；成功后清失败计数并放行本会话。
    pub fn set_launch_secret(&mut self, new_pw: &str, old_pw: Option<&str>, now_unix: i64) -> Result<()> {
        if new_pw.is_empty() {
            return Err(ServiceError::Invalid("启动密码不能为空".into()));
        }
        if new_pw.chars().count() > MAX_PASSWORD_LEN {
            return Err(ServiceError::Invalid(format!("启动密码超长（上限 {MAX_PASSWORD_LEN}）")));
        }
        if self.launch_secret_configured() {
            let remain = self.launch_locked_remaining(now_unix);
            if remain > 0 {
                return Err(ServiceError::Invalid(format!("启动密码已锁定，请 {remain} 秒后重试")));
            }
            let hash = self.db.get_setting(keys::LAUNCH_HASH).ok().flatten().unwrap_or_default();
            let salt = self.db.get_setting(keys::LAUNCH_SALT).ok().flatten().unwrap_or_default();
            if !crypto::verify_launch_secret(old_pw.unwrap_or(""), &hash, &salt) {
                return Err(ServiceError::Invalid("原启动密码不正确".into()));
            }
        }
        let salt = crypto::random_bytes_16();
        let hash = crypto::hash_launch_secret(new_pw, &salt);
        let salt_b64 = crypto::b64_encode(&salt);
        self.db.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?1, ?2) ON CONFLICT(Key) DO UPDATE SET Value=excluded.Value;",
                rusqlite::params![keys::LAUNCH_HASH, hash],
            )?;
            tx.execute(
                "INSERT INTO Settings (Key, Value) VALUES (?1, ?2) ON CONFLICT(Key) DO UPDATE SET Value=excluded.Value;",
                rusqlite::params![keys::LAUNCH_SALT, salt_b64],
            )?;
            Ok(())
        })?;
        self.reset_launch_failures();
        self.launch_unlocked = true;
        Ok(())
    }

    /// 移除启动密码（需当前密码正确）。未配置时为空操作。
    pub fn remove_launch_secret(&mut self, current_pw: &str) -> Result<()> {
        if !self.launch_secret_configured() {
            return Ok(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let remain = self.launch_locked_remaining(now);
        if remain > 0 {
            return Err(ServiceError::Invalid(format!("启动密码已锁定，请 {remain} 秒后重试")));
        }
        let hash = self.db.get_setting(keys::LAUNCH_HASH).ok().flatten().unwrap_or_default();
        let salt = self.db.get_setting(keys::LAUNCH_SALT).ok().flatten().unwrap_or_default();
        if !crypto::verify_launch_secret(current_pw, &hash, &salt) {
            return Err(ServiceError::Invalid("原启动密码不正确".into()));
        }
        self.db.with_transaction(|tx| {
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::LAUNCH_HASH])?;
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::LAUNCH_SALT])?;
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::LAUNCH_FAIL_COUNT])?;
            tx.execute("DELETE FROM Settings WHERE Key=?1;", rusqlite::params![keys::LAUNCH_LOCKED_UNTIL])?;
            Ok(())
        })?;
        self.reset_launch_failures();
        self.launch_unlocked = true;
        Ok(())
    }

    /// 锁定（丢弃会话态：启动密码与主密码都要重新解锁；对应退出重开的效果）。
    pub fn lock_all(&mut self) {
        self.master_key = None;
        self.launch_unlocked = !self.launch_secret_configured();
    }
}
