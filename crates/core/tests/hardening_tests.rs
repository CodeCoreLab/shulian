//! 第三轮审计加固测试：锁态保护、错误类型、部分重排、迁移幂等、分组覆盖跨语言格式、备份一致性。

use shulian_core::crypto::AesLocalProtector;
use shulian_core::db::{Database, keys};
use shulian_core::model::GroupOptions;
use shulian_core::rdp::RdpOptions;
use shulian_core::service::{ConnectionForm, Repo, ServiceError};
use shulian_core::settings::{AppSettings, normalize_resolution};

fn temp_db(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "shulian-hard-{tag}-{}-{n}.db",
        std::process::id()
    ))
}

fn repo_at(p: &std::path::Path) -> Repo {
    Repo::new(
        Database::open(p).unwrap(),
        Box::new(AesLocalProtector::new("m-hard", "L1$")),
    )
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
fn missing_id_is_not_found_error() {
    let p = temp_db("nf");
    let r = repo_at(&p);
    assert!(matches!(r.update_connection(999, &form("h", "")), Err(ServiceError::NotFound(_))));
    assert!(matches!(r.connection_credentials(999), Err(ServiceError::NotFound(_))));
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn master_locked_blocks_new_secret_but_allows_metadata_edit() {
    let p = temp_db("mlock");
    let mut r = repo_at(&p);
    let a = r.create_connection(&form("a.local", "pw-a")).unwrap();
    r.set_master_secret("master-pw").unwrap();

    // 重启/新会话 = master_key=None（未解锁）
    let db2 = Database::open(&p).unwrap();
    let mut r2 = Repo::new(db2, Box::new(AesLocalProtector::new("m-hard", "L1$")));
    assert!(r2.is_master_configured() && !r2.has_master_key());

    // 写非空密码必须被拒，防止 M1$ 库里混入只能在本机解的 D1$/L1$ 密文
    let err = r2.create_connection(&form("b.local", "secret-1")).unwrap_err();
    assert!(err.to_string().contains("主密码"));
    let err = r2.update_connection(a.id, &form("a.local", "changed")).unwrap_err();
    assert!(err.to_string().contains("主密码"));
    assert_eq!(r2.db.load_all().unwrap().len(), 1, "拒绝写入不得新增行");

    // 空密码（=保留原密文）改备注/主机仍允许，原 M1$ 密文不动
    let mut f = form("a-renamed.local", "");
    f.remark = "只改备注".into();
    let up = r2.update_connection(a.id, &f).unwrap();
    assert!(up.secret_cipher.starts_with("M1$"));
    assert_eq!(up.remark, "只改备注");

    // 解锁后可以正常写
    assert!(r2.unlock_master("master-pw"));
    r2.create_connection(&form("b.local", "secret-1")).unwrap();
    let _ = (&mut r, a);
    drop(r);
    drop(r2);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn partial_reorder_preserves_other_rows_positions_and_rejects_duplicates() {
    let p = temp_db("reorder");
    let r = repo_at(&p);
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(r.create_connection(&form(&format!("h{i}"), "")).unwrap().id);
    }
    assert!(r.reorder(&[ids[0], ids[0], ids[1]]).is_err(), "重复 id 必须拒绝");
    assert!(r.reorder(&[ids[0], 99999]).is_err(), "未知 id 必须拒绝");

    // 只提交 [id2, id0]（两个位置原来在 index 2 和 index 0）→ 这两个位置换成 id2, id0，其余保持不动
    r.reorder(&[ids[2], ids[0]]).unwrap();
    let after: Vec<i64> = r.db.load_all().unwrap().into_iter().map(|c| c.id).collect();
    assert_eq!(after, vec![ids[2], ids[1], ids[0], ids[3], ids[4]]);
    drop(r);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn group_override_reads_csharp_pascalcase_and_writes_pascalcase() {
    let p = temp_db("grp");
    let db = Database::open(&p).unwrap();
    // 原版 C# 写入的 JSON（PascalCase 字段 + 原始大小写组名）
    db.set_setting(
        keys::OPTION_GROUP_OVERRIDES,
        r#"{"Prod":{"Resolution":"1920*1080","RedirectClipboard":false,"RedirectLocalDrive":true,"LocalDriveLetter":"*"}}
"#,
    )
    .unwrap();
    let got = db.get_group_override("prod").unwrap().unwrap();
    assert_eq!(got.resolution.as_deref(), Some("1920*1080"));
    assert_eq!(got.redirect_clipboard, Some(false));
    assert_eq!(got.redirect_local_drive, Some(true));
    assert_eq!(got.local_drive_letter.as_deref(), Some("*"));
    assert_eq!(db.group_override_names().unwrap(), vec!["Prod".to_string()]);

    // 修改大小写不同的同组名 → 替换而非并存两个 key；落盘保留原大小写 + PascalCase 字段
    db.set_group_override(
        "PROD",
        Some(&GroupOptions { redirect_local_drive: Some(false), ..Default::default() }),
    )
    .unwrap();
    let raw = db.get_setting(keys::OPTION_GROUP_OVERRIDES).unwrap().unwrap();
    assert!(raw.contains("\"PROD\""), "保留本次写入的组名大小写: {raw}");
    assert!(raw.contains("\"RedirectLocalDrive\":false"), "落盘 PascalCase 供 C# 读取: {raw}");
    assert_eq!(db.group_override_names().unwrap().len(), 1);
    drop(db);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn migration_handles_partial_columns_and_repair_flag() {
    let p = temp_db("mig");
    {
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute_batch(
            "CREATE TABLE Connections (Id INTEGER PRIMARY KEY AUTOINCREMENT, Host TEXT NOT NULL, Port INTEGER NOT NULL DEFAULT 3389, UserName TEXT NOT NULL DEFAULT '', Password TEXT NOT NULL DEFAULT '', Remark TEXT NOT NULL DEFAULT '', SortOrder INTEGER NOT NULL DEFAULT 0, GroupName TEXT NOT NULL DEFAULT '');
             CREATE TABLE Settings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL DEFAULT '');
             INSERT INTO Connections (Host, GroupName) VALUES ('legacy.local', 'old');
             INSERT INTO Settings (Key, Value) VALUES ('schema.version', '2');
             PRAGMA journal_mode=WAL;",
        )
        .unwrap();
    }
    let db = Database::open(&p).unwrap();
    let all = db.load_all().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].host, "legacy.local");
    assert_eq!(all[0].protocol, "rdp", "部分迁移的库必须补齐 Protocol 列");
    assert_eq!(db.get_setting(keys::SCHEMA_VERSION).unwrap().as_deref(), Some("2"));
    drop(db);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn pre_import_db_bak_contains_uncommitted_checkpoint_wal_rows() {
    let live_p = temp_db("live");
    let src_p = temp_db("src");
    {
        // 往 src 写 1 行并导出备份
        let db_src = Database::open(&src_p).unwrap();
        db_src.vacuum_into(&temp_db("unused")).ok();
        let mut it = shulian_core::model::ConnectionItem { host: "from-backup.local".into(), ..Default::default() };
        db_src.insert(&mut it).unwrap();
        let snap = temp_db("snap");
        db_src.vacuum_into(&snap).unwrap();

        // live 库开 WAL 写 3 行（不手动 checkpoint，让数据留在 -wal 里）
        let mut db_live = Database::open(&live_p).unwrap();
        for i in 0..3 {
            let mut it = shulian_core::model::ConnectionItem { host: format!("wal-{i}.local"), ..Default::default() };
            db_live.insert(&mut it).unwrap();
        }
        // 导入备份替换 live 库
        db_live.replace_from_backup(&snap).unwrap();
        assert_eq!(db_live.load_all().unwrap().len(), 1);
        assert_eq!(db_live.load_all().unwrap()[0].host, "from-backup.local");

        // .db.bak 必须是包含 WAL 3 条记录的一致快照（不是只有空主文件/缺 WAL 页）
        let bak_p = live_p.with_extension("db.bak");
        let bak = Database::open(&bak_p).unwrap();
        assert_eq!(bak.load_all().unwrap().len(), 3, ".db.bak 必须包含 WAL 中的全部已提交数据");
        drop(bak);
        shulian_core::db::cleanup_test_files(&bak_p);
        shulian_core::db::cleanup_test_files(&snap);
    }
    for p in [live_p, src_p] {
        shulian_core::db::cleanup_test_files(&p);
        let _ = std::fs::remove_file(p.with_extension("db-wal"));
        let _ = std::fs::remove_file(p.with_extension("db-shm"));
    }
}

#[test]
fn resolution_normalization_rules() {
    assert_eq!(normalize_resolution("").unwrap(), "1920*1080");
    assert_eq!(normalize_resolution("全屏").unwrap(), "全屏");
    assert_eq!(normalize_resolution(" 1920x1080 ").unwrap(), "1920x1080");
    assert_eq!(normalize_resolution("2560*1440").unwrap(), "2560*1440");
    assert!(normalize_resolution("not-a-res").is_err());
    assert!(normalize_resolution("10*10").is_err());
    assert!(normalize_resolution("0*1080").is_err());

    // 脏 custom_display 读入自动夹取，避免改别的设置时被连带拒绝
    let p = temp_db("dirty-set");
    let db = Database::open(&p).unwrap();
    db.set_setting(keys::OPTION_CUSTOM_DISPLAY, r#"{"ColorDepth":99,"AudioMode":8,"AuthLevel":7}"#).unwrap();
    let s = AppSettings::load(&db);
    assert!(s.validate().is_ok(), "load 后脏值应归位为合法设置: {:?}", s.validate());
    assert_eq!(s.advanced.color_depth, 32);
    assert_eq!(s.advanced.audio_mode, 2);
    assert_eq!(s.advanced.auth_level, 2);
    drop(db);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn drive_spec_rejects_non_ascii_without_panic() {
    assert_eq!(RdpOptions::normalize_drive_spec("中文"), "");
    assert_eq!(RdpOptions::normalize_drive_spec("d:"), r"D:\;");
    assert_eq!(RdpOptions::normalize_drive_spec(r"D:\"), r"D:\;");
    assert_eq!(RdpOptions::normalize_drive_spec("*"), "*");
    assert_eq!(RdpOptions::normalize_drive_spec("D;C:\\"), "");
}
