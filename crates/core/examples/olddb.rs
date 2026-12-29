//! 老库冒烟：打开现版 data.db 副本，验证 schema 直读不迁移、记录可读。
//! 用法：cargo run -p shulian-core --example olddb -- <data.db 路径>

use shulian_core::db::Database;

fn main() {
    let path = std::env::args().nth(1).expect("usage: olddb <data.db>");
    let db = Database::open(&path).expect("open old db");
    let all = db.load_all().expect("load_all");
    println!("schema_version={:?}", db.get_setting("schema.version").unwrap());
    println!("connections={}", all.len());
    for c in &all {
        let prefix: String = c.secret_cipher.chars().take(3).collect();
        println!(
            "id={} host={} port={} user={} cipher_prefix={} cipher_len={}",
            c.id,
            c.host,
            c.port,
            c.user_name,
            prefix,
            c.secret_cipher.len()
        );
    }
}
