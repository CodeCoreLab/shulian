//! 跨语言对账夹具：用 Rust 实现对 Python 生成的随机向量做加解密校验。
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 { eprintln!("usage: xcheck <mode> <input>"); std::process::exit(2); }
    let mode = &args[1];
    match mode.as_str() {
        "m1-enc" => {
            let key = shulian_core::crypto::derive_key("pw", b"0123456789abcdef");
            println!("{}", shulian_core::crypto::aes_gcm_encrypt(&args[2], &key).unwrap());
        }
        "m1-dec" => {
            let key = shulian_core::crypto::derive_key(&args[3], b"0123456789abcdef");
            println!("{}", shulian_core::crypto::aes_gcm_decrypt(&args[2], &key).unwrap());
        }
        _ => eprintln!("unknown mode"),
    }
}
