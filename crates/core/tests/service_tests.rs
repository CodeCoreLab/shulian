//! 服务层集成测试：主密码全量重加密、整批中止语义、CRUD、分组覆盖。

use shulian_core::crypto::{AesLocalProtector, PREFIX_MASTER};
use shulian_core::db::Database;
use shulian_core::service::{ConnectionForm, Repo};

fn repo(tag: &str) -> (Repo, std::path::PathBuf) {
    let mut p = std::env::temp_dir();
    // 每个用例独立库文件：共用同一路径会互相污染（本次已实测踩坑）
    p.push(format!("shulian-svc-{}-{}-{}.db", tag, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    shulian_core::db::cleanup_test_files(&p);
    let db = Database::open(&p).unwrap();
    let protector = AesLocalProtector::new(b"", "machine-test-001", "L1$");
    (Repo::new(db, Box::new(protector)), p)
}

fn form(host: &str, secret: &str) -> ConnectionForm {
    ConnectionForm {
        host: host.into(),
        port: 3389,
        user_name: "Administrator".into(),
        secret: secret.into(),
        remark: String::new(),
        group_name: String::new(),
    }
}

#[test]
fn create_encrypts_and_roundtrips() {
    let (r, p) = repo("create_encrypts_and_roundtrips");
    let item = r.create_connection(&form("10.0.0.9", "P@ssw0rd")).unwrap();
    assert!(item.secret_cipher.starts_with("L1$"));
    assert!(!item.secret_cipher.contains("P@ssw0rd"));
    // 落库是密文
    assert!(r.list_connections().unwrap()[0].secret_cipher.starts_with("L1$"));
    // 取凭据是明文
    let (_, plain) = r.connection_credentials(item.id).unwrap();
    assert_eq!(plain, "P@ssw0rd");
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn update_with_empty_secret_keeps_old_cipher() {
    let (r, p) = repo("update_with_empty_secret_keeps_old_cipher");
    let item = r.create_connection(&form("10.0.0.9", "keep-me")).unwrap();
    let mut f = form("10.0.0.10", "");
    f.remark = "改主机".into();
    let updated = r.update_connection(item.id, &f).unwrap();
    assert_eq!(updated.secret_cipher, item.secret_cipher);
    assert_eq!(updated.host, "10.0.0.10");
    assert_eq!(r.connection_credentials(item.id).unwrap().1, "keep-me");
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn master_secret_reencrypts_all_and_blocks_when_locked() {
    let (mut r, p) = repo("master_secret_reencrypts_all_and_blocks_when_locked");
    let a = r.create_connection(&form("a.local", "pw-a")).unwrap();
    let b = r.create_connection(&form("b.local", "pw-b")).unwrap();

    // 设置主密码 → 全部重加密成 M1$，且不需要先解锁（本机密文可直接解）
    let n = r.set_master_secret("master-pw-1").unwrap();
    assert_eq!(n, 2);
    let all = r.list_connections().unwrap();
    assert!(all.iter().all(|c| c.secret_cipher.starts_with(PREFIX_MASTER)));

    // 新实例：未解锁时 M1$ 解不开 → 整批中止（不改任何东西）
    let db2 = Database::open(&p).unwrap();
    let mut r2 = Repo::new(db2, Box::new(AesLocalProtector::new(b"", "machine-test-001", "L1$")));
    assert!(!r2.has_master_key());
    let err = r2.remove_master_secret().unwrap_err();
    assert!(err.to_string().contains("请先解锁"));
    let err2 = r2.set_master_secret("master-pw-2").unwrap_err();
    assert!(err2.to_string().contains("无法解密"));
    // 数据仍在
    assert_eq!(r2.list_connections().unwrap().len(), 2);

    // 正确主密码解锁 → 可解出明文 → 改主密码成功
    assert!(r2.unlock_master("master-pw-1"));
    assert_eq!(r2.connection_credentials(a.id).unwrap().1, "pw-a");
    assert_eq!(r2.connection_credentials(b.id).unwrap().1, "pw-b");
    assert!(!r2.unlock_master("wrong-pw"));

    // 移除主密码 → 回退 L1$
    let m = r2.remove_master_secret().unwrap();
    assert_eq!(m, 2);
    let all2 = r2.list_connections().unwrap();
    assert!(all2.iter().all(|c| c.secret_cipher.starts_with("L1$")));

    let _ = a;
    let _ = b;
    drop(r);
    drop(r2);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn wrong_master_does_not_unlock() {
    let (mut r, p) = repo("wrong_master_does_not_unlock");
    r.set_master_secret("right").unwrap();
    assert!(!r.unlock_master("wrong"));
    assert!(r.unlock_master("right"));
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn validation_and_whitelist() {
    let (r, p) = repo("validation_and_whitelist");
    assert!(r.create_connection(&form("", "x")).is_err());
    let mut f = form("h", "x");
    f.port = 70000;
    assert!(r.create_connection(&f).is_err());
    // 服务层禁止写内部键
    assert!(r.set_setting("master.key.verifier", "x").is_err());
    assert!(r.set_setting("options.sort_mode", "recent").is_ok());
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn reorder_rejects_unknown_id() {
    let (r, p) = repo("reorder_rejects_unknown_id");
    let a = r.create_connection(&form("a", "x")).unwrap();
    assert!(r.reorder(&[a.id, 9999]).is_err());
    assert!(r.reorder(&[a.id]).is_ok());
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}
