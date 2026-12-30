//! 构建脚本：Windows 下必须把 `requireAdministrator` manifest 嵌进 helper。
//!
//! 仅当目标为 Windows 时嵌入；若本机 `windres` / `rc.exe` 不在 PATH，会先尝试常见
//! MinGW 安装目录。嵌入失败直接报错（不能让「无 manifest 的 helper」静默出包：
//! 那样它永远拿不到管理员权限，所有提权 op 都会失败）。

fn find_rc_tool() -> bool {
    let probe = |exe: &str| -> bool {
        std::process::Command::new(exe)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    if probe("windres") || probe("llvm-windres") || probe("rc.exe") {
        return true;
    }
    // 常见 MinGW 安装目录：补进 PATH 让 embed-resource 找到 windres
    let candidates = [
        r"C:\mingw64\bin",
        r"C:\msys64\mingw64\bin",
        r"C:\msys64\ucrt64\bin",
        r"C:\msys64\clang64\bin",
    ];
    let mut extra: Vec<String> = Vec::new();
    for dir in candidates {
        if std::path::Path::new(dir).join("windres.exe").exists() {
            extra.push(dir.to_string());
        }
    }
    if extra.is_empty() {
        return false;
    }
    let old = std::env::var("PATH").unwrap_or_default();
    let mut new_path = extra.join(";");
    if !old.is_empty() {
        new_path.push(';');
        new_path.push_str(&old);
    }
    std::env::set_var("PATH", new_path);
    probe("windres")
}

fn main() {
    println!("cargo:rerun-if-changed=shulian-helper.manifest");
    println!("cargo:rerun-if-changed=../tauri-shell/icons/icon.ico");
    println!("cargo:rerun-if-changed=shulian-helper.rc");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    if !find_rc_tool() {
        panic!("找不到 windres/rc.exe，无法嵌入 requireAdministrator manifest；请安装 MinGW 或 VS Build Tools");
    }
    // 只把 manifest 链进 bin 本尊（compile_for），**不要**链进 test harness：
    // requireAdministrator 的 test exe 在非提权会话里根本起不来（Access denied）。
    embed_resource::compile_for("shulian-helper.rc", ["shulian-helper"], embed_resource::NONE)
        .manifest_required()
        .expect("嵌入 helper manifest 失败（requireAdministrator 必须生效）");
}
