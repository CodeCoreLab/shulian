//! 启动密码门禁集成测试：与现版 C# TryLogin 语义逐条对齐（5 次失败锁定、锁定期间拒正确密码、落库持久）。

use shulian_core::crypto::AesLocalProtector;
use shulian_core::db::Database;
use shulian_core::service::Repo;
use shulian_core::service_launch::LaunchUnlock;

fn repo(tag: &str) -> (Repo, std::path::PathBuf) {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "shulian-launch-{}-{}-{}.db",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    shulian_core::db::cleanup_test_files(&p);
    let db = Database::open(&p).unwrap();
    (Repo::new(db, Box::new(AesLocalProtector::new(b"", "m-l", "L1$"))), p)
}

const T0: i64 = 1_800_000_000;

#[test]
fn no_secret_means_gate_open() {
    let (r, p) = repo("no_secret");
    assert!(!r.launch_secret_configured());
    assert!(r.launch_gate_open());
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn configure_then_gate_closed_until_unlock() {
    let (mut r, p) = repo("configure");
    r.set_launch_secret("open-sesame", None, T0).unwrap();
    assert!(r.launch_secret_configured());
    assert!(r.launch_gate_open()); // 设置后本会话放行

    // 重开（新 Repo 实例 = 新进程会话）：门禁关
    drop(r);
    let db = Database::open(&p).unwrap();
    let mut r2 = Repo::new(db, Box::new(AesLocalProtector::new(b"", "m-l", "L1$")));
    assert!(!r2.launch_gate_open());
    assert_eq!(r2.unlock_launch("wrong", T0), LaunchUnlock::Wrong { remaining: 4 });
    assert!(!r2.launch_gate_open());
    assert_eq!(r2.unlock_launch("open-sesame", T0), LaunchUnlock::Ok);
    assert!(r2.launch_gate_open());
    drop(r2);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn five_failures_lock_and_persist_across_restart() {
    let (mut r, p) = repo("lockout");
    r.set_launch_secret("right-pw", None, T0).unwrap();
    // 模拟新会话
    r.lock_all();
    assert!(!r.launch_gate_open());
    for i in 1..=4 {
        assert_eq!(r.unlock_launch("bad", T0), LaunchUnlock::Wrong { remaining: 5 - i });
    }
    // 第 5 次：锁定 1 分钟
    assert_eq!(r.unlock_launch("bad", T0), LaunchUnlock::Locked { seconds: 60 });
    assert_eq!(r.launch_locked_remaining(T0), 60);
    // 锁定期间：正确密码也被拒
    assert_eq!(r.unlock_launch("right-pw", T0 + 30), LaunchUnlock::Locked { seconds: 30 });

    // 重启（换 Repo）仍锁：计数与截止时间已落库
    drop(r);
    let db = Database::open(&p).unwrap();
    let mut r2 = Repo::new(db, Box::new(AesLocalProtector::new(b"", "m-l", "L1$")));
    assert_eq!(r2.unlock_launch("right-pw", T0 + 59), LaunchUnlock::Locked { seconds: 1 });
    // 过锁定期后正确密码通过，失败计数清零
    assert_eq!(r2.unlock_launch("right-pw", T0 + 61), LaunchUnlock::Ok);
    assert_eq!(r2.launch_locked_remaining(T0 + 61), 0);
    drop(r2);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn failures_accumulate_after_lock_expiry() {
    let (mut r, p) = repo("accumulate");
    r.set_launch_secret("right-pw", None, T0).unwrap();
    r.lock_all();
    // 5 次失败 → failures=5 → 锁 1 分钟
    for _ in 0..5 {
        let _ = r.unlock_launch("bad", T0);
    }
    assert_eq!(r.unlock_launch("bad", T0), LaunchUnlock::Locked { seconds: 60 });
    // 对齐 C#：锁过期后失败计数不清零，再错一次 failures=6 立即再锁（1*(6/5)=1 分钟）
    let t1 = T0 + 61;
    assert_eq!(r.unlock_launch("bad", t1), LaunchUnlock::Locked { seconds: 60 });
    // 一路错到 failures=9（每轮等锁过期）：6/7/8/9 各锁 1 分钟（1*(n/5)=1）；第 10 次 → 2 分钟
    let mut t = t1;
    for _ in 6..9 {
        t += 61;
        assert_eq!(r.unlock_launch("bad", t), LaunchUnlock::Locked { seconds: 60 });
    }
    t += 61;
    assert_eq!(r.unlock_launch("bad", t), LaunchUnlock::Locked { seconds: 120 });
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn change_and_remove_require_old_secret() {
    let (mut r, p) = repo("change");
    r.set_launch_secret("first", None, T0).unwrap();
    assert!(r.set_launch_secret("second", Some("wrong"), T0).is_err());
    r.set_launch_secret("second", Some("first"), T0).unwrap();
    r.lock_all();
    assert_eq!(r.unlock_launch("first", T0), LaunchUnlock::Wrong { remaining: 4 });
    assert_eq!(r.unlock_launch("second", T0), LaunchUnlock::Ok);
    // 移除也需要当前密码
    assert!(r.remove_launch_secret("first").is_err());
    r.remove_launch_secret("second").unwrap();
    assert!(!r.launch_secret_configured());
    assert!(r.launch_gate_open());
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn empty_secret_rejected() {
    let (mut r, p) = repo("empty");
    assert!(r.set_launch_secret("", None, T0).is_err());
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}
