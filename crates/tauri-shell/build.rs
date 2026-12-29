fn main() {
    // 应用级命令 ACL：只登记 hide_main_window（页面在 http://127.0.0.1:<port>，属 remote origin，
    // 必须显式 allow 才能被 IPC 调用；其余命令一律拒绝）。
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(&["hide_main_window"])),
    )
    .expect("tauri_build::try_build failed");
}
