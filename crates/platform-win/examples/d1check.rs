//! 兼容性验证：用 platform-win 的 DPAPI 实现解现版 data.db 里的 D1$ 密文。
//! 只打印「解密成功 + 明文长度」，不回显明文（避免把真实密码打进终端/日志）。
//!
//! 用法：cargo run -p shulian-platform-win --example d1check -- <data.db 副本路径>

use shulian_core::crypto::{split_cipher, CipherShape, LocalProtector};
use shulian_core::db::Database;
use shulian_platform_win::DpapiProtector;

fn main() {
    let path = std::env::args().nth(1).expect("usage: d1check <data.db>");
    let db = Database::open(&path).expect("open db");
    let all = db.load_all().expect("load");
    println!("connections={}", all.len());
    let p = DpapiProtector;
    for c in &all {
        let (kind, body) = match split_cipher(&c.secret_cipher) {
            CipherShape::Dpapi(b) => ("D1$", b),
            CipherShape::Master(b) => ("M1$", b),
            CipherShape::Local(b) => ("L1$", b),
        };
        if kind == "D1$" {
            match p.unprotect(&body) {
                Ok(plain) => println!("id={} host={} prefix={} decrypt=OK plain_len={}", c.id, c.host, kind, plain.chars().count()),
                Err(e) => println!("id={} host={} prefix={} decrypt=FAIL err={}", c.id, c.host, kind, e),
            }
        } else {
            println!("id={} host={} prefix={} (非 D1$，跳过)", c.id, c.host, kind);
        }
    }
}
