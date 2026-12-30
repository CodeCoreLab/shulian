fn main() {
    println!("cargo:rerun-if-changed=tolink.rc");
    println!("cargo:rerun-if-changed=../tauri-shell/icons/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for("tolink.rc", ["StarCodeDevUpdater"], embed_resource::NONE)
            .manifest_optional()
            .expect("嵌入更新器图标失败");
    }
}
