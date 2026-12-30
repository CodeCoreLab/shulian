//! 集成测试：老库打开、CRUD 往返、分组覆盖、导入拒绝非 SQLite 文件。

use shulian_core::db::{Database, keys};
use shulian_core::model::{ConnectionItem, GroupOptions};

fn temp_path(name: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("shulian-test-{}-{}.db", name, std::process::id()));
    shulian_core::db::cleanup_test_files(&p);
    p
}

#[test]
fn open_fresh_db_and_roundtrip() {
    let p = temp_path("roundtrip");
    let db = Database::open(&p).unwrap();
    assert!(db.load_all().unwrap().is_empty());

    let mut item = ConnectionItem {
        host: "10.0.0.1".into(),
        port: 3389,
        ..Default::default()
    };
    db.insert(&mut item).unwrap();
    assert!(item.id > 0);

    let all = db.load_all().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].host, "10.0.0.1");
    assert_eq!(all[0].protocol, "rdp");

    item.remark = "改了备注".into();
    db.update(&item).unwrap();
    assert_eq!(db.load_all().unwrap()[0].remark, "改了备注");

    db.delete(item.id).unwrap();
    assert!(db.load_all().unwrap().is_empty());

    drop(db);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn settings_and_group_override() {
    let p = temp_path("settings");
    let db = Database::open(&p).unwrap();
    db.set_setting(keys::OPTION_SORT_MODE, "recent").unwrap();
    assert_eq!(
        db.get_setting(keys::OPTION_SORT_MODE).unwrap().as_deref(),
        Some("recent")
    );
    db.set_group_override(
        "测试组",
        Some(&GroupOptions {
            redirect_clipboard: Some(false),
            ..Default::default()
        }),
    )
    .unwrap();
    assert_eq!(
        db.get_group_override("测试组").unwrap().unwrap().redirect_clipboard,
        Some(false)
    );
    // 全继承即视为清除（不留空壳）
    db.set_group_override("测试组", Some(&GroupOptions::default())).unwrap();
    assert!(db.get_group_override("测试组").unwrap().is_none());
    drop(db);
    shulian_core::db::cleanup_test_files(&p);
}

#[test]
fn backup_export_then_import_roundtrip() {
    let p = temp_path("backup-src");
    let out = temp_path("backup-out");
    let db = Database::open(&p).unwrap();
    let mut item = ConnectionItem {
        host: "rdp.example".into(),
        ..Default::default()
    };
    db.insert(&mut item).unwrap();
    drop(db);

    shulian_core::db::backup_export(&p, &out).unwrap();
    assert!(out.exists());

    let restored = temp_path("backup-restored");
    {
        let mut db2 = Database::open(&restored).unwrap();
        db2.replace_from_backup(&out).unwrap();
        assert_eq!(db2.load_all().unwrap()[0].host, "rdp.example");
    }

    for f in [p, out, restored] {
        shulian_core::db::cleanup_test_files(&f);
    }
}

#[test]
fn import_rejects_non_sqlite_file() {
    let dst = temp_path("import-dst");
    let bad = temp_path("badfile");
    std::fs::write(&bad, b"not a sqlite file at all").unwrap();
    let mut db = Database::open(&dst).unwrap();
    assert!(db.replace_from_backup(&bad).is_err());
    drop(db);
    shulian_core::db::cleanup_test_files(&dst);
    shulian_core::db::cleanup_test_files(&bad);
}


#[test]
fn replace_from_backup_swaps_live_db_and_keeps_usable() {
    // 打开中的库（有连接）→ replace_from_backup 换入另一份备份 → 句柄继续可用且读到新数据
    let live = temp_path("replace-live");
    let src = temp_path("replace-src");
    let snapshot = temp_path("replace-snap");

    {
        let db = Database::open(&src).unwrap();
        let mut it = ConnectionItem { host: "new-host.example".into(), ..Default::default() };
        db.insert(&mut it).unwrap();
        shulian_core::db::backup_export(&src, &snapshot).unwrap();
    }

    let mut db = Database::open(&live).unwrap();
    let mut old = ConnectionItem { host: "old-host.example".into(), ..Default::default() };
    db.insert(&mut old).unwrap();
    assert_eq!(db.load_all().unwrap()[0].host, "old-host.example");

    db.replace_from_backup(&snapshot).unwrap();
    let after = db.load_all().unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].host, "new-host.example", "替换后应读到备份内容");
    // 句柄仍可用（可继续写）
    let mut again = ConnectionItem { host: "post.example".into(), ..Default::default() };
    db.insert(&mut again).unwrap();
    assert_eq!(db.load_all().unwrap().len(), 2);
    drop(db);
    shulian_core::db::cleanup_test_files(&live);
    shulian_core::db::cleanup_test_files(&src);
    shulian_core::db::cleanup_test_files(&snapshot);
}

#[test]
fn replace_from_backup_rejects_bad_file_without_touching_live() {
    let live = temp_path("replace-bad-live");
    let bad = temp_path("replace-bad-src");
    std::fs::write(&bad, b"not a sqlite file").unwrap();

    let mut db = Database::open(&live).unwrap();
    let mut it = ConnectionItem { host: "keep-me.example".into(), ..Default::default() };
    db.insert(&mut it).unwrap();

    assert!(db.replace_from_backup(&bad).is_err());
    assert_eq!(db.load_all().unwrap()[0].host, "keep-me.example", "坏文件不能动原库");
    drop(db);
    shulian_core::db::cleanup_test_files(&live);
    shulian_core::db::cleanup_test_files(&bad);
}
