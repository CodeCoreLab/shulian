# 枢联（ShuLian）Rust 重构版

Windows 远程桌面连接管理器，一套 Rust 代码产出四个产物，零 .NET 依赖。

| 产物 | 形态 | 平台 |
|---|---|---|
| `shulian.exe` | Tauri 2 桌面外壳（内嵌本地服务 + 托盘/单实例/自启） | Windows x64（WebView2） |
| `shulian-server` | axum 本地服务 + 静态 UI（嵌二进制） | Windows / Linux x64 / Linux arm64 |
| `shulian-helper.exe` | 提权辅助进程（requireAdministrator，白名单 5 个 op） | Windows x64 |
| `StarCodeDevUpdater.exe` | 独立签名更新器（Ed25519 验签 + 流式 SHA-256） | Windows x64 |

## 目录

```
crates/
  core/            平台无关：模型 / SQLite / 加密(D1$ M1$ L1$) / 探活 / .rdp / 业务门面 /
                   启动密码门禁 / server_ops（本机 RDP 管理事务 + helper 协议）
  server/          axum 路由 + 令牌鉴权 + 启动密码门禁(423) + rust-embed(ui)
  platform-win/    DPAPI(D1$)、CredWriteW、mstsc 拉起、注册表/netsh/GetTcpTable2、helper 客户端(runas)
  platform-linux/  xfreerdp（密码走 stdin /from:stdin）、machine-id 派生 L1$
  helper/          提权二进制（白名单 op + manifest requireAdministrator）
  updater/         StarCodeDevUpdater（验签/下载校验/--apply 静默安装）
  tauri-shell/     Windows 桌面壳（独立 workspace，tauri 需 MSVC；CI windows-latest 编译）
ui/                单页 UI（Shoelace 2.20 vendored + SortableJS + Colors.xaml 令牌映射）
docs/              方案与界面截图
```

## 本机构建 / 测试（Windows，GNU 工具链即可）

```bash
PATH="/c/mingw64/bin:$PATH" cargo test --workspace
PATH="/c/mingw64/bin:$PATH" cargo build -p shulian-server
SHULIAN_DB=/tmp/x.db ./target/debug/shulian-server.exe --port 0   # stdout 打 SHULIAN_URL http://127.0.0.1:<port>/#token=...
```

- 三平台产物（win-x64 / linux-x64 / linux-arm64）由 `.github/workflows/build.yml` 在 GitHub Runner 原生编译。
- 本机没装 MSVC Build Tools：`tauri-shell`（Tauri 2 官方仅支持 MSVC）走 CI windows-latest 构建；
  `cargo build -p shulian-shell` 在本机会在链接期失败，属预期。

## 发布打包与自动更新（无 .NET 依赖）

- 打包脚本：`scripts/release_package.py`（调用 NSIS `scripts/installer.nsi`），一次产出：
  - `shulian-<ver>-setup.exe`：NSIS 安装包，装到 `%LOCALAPPDATA%\StarCodeDev\shulian`（默认无需管理员），快捷方式指向 `StarCodeDevUpdater.exe`。
  - `shulian-<ver>-win-x64.zip`：便携包，解压即用（含 `shulian.exe`/`shulian-server.exe`/`shulian-helper.exe`/`StarCodeDevUpdater.exe`/`WebView2Loader.dll`/`update-config.json`）。
  - `update.json` + `update.json.sig`：更新清单与 Ed25519 签名（未给 `--private-key` 时只出未签名 dry-run 包）。
- 更新器约定：`tool_id=shulian`（与原 `xmdesktop` 安装目录、配置、单实例互斥相互隔离）。常驻模式会按 `update-config.json` 拉起 `executable`（`shulian.exe`），发现新版本时先关闭安装目录内同名进程再静默安装并重启；`--check` 仅诊断不安装，`--once` 查一次有更新就装。
- 本机手动打包示例：
  ```bash
  mkdir -p dist/runtime
  cp target/release/{StarCodeDevUpdater,shulian-helper,shulian-server}.exe dist/runtime/
  cp crates/tauri-shell/target/release/{shulian.exe,WebView2Loader.dll} dist/runtime/
  python scripts/release_package.py --version 0.1.0 --output-dir dist/release --payload-dir dist/runtime --no-shortcuts
  ```
- CI：`.github/workflows/build.yml` 每次 push 自动构建并打未签名测试包（上传为 workflow artifact `dist-win-x64`）；手动触发时勾选 `sign_release=true` 才会读取 Secret `STARCODEDEV_SIGNING_PRIVATE_KEY` 签名并发布正式 `v<version>` Release（需先在 `CodeCoreLab/shulian` 配置该 Secret，值为 `public_key` 对应的 32 字节 Base64 Ed25519 私钥）。

## 安全边界

- 服务只绑 `127.0.0.1`；所有 `/api/*` 要求 `X-Shulian-Token`（常量时间比较）；UI 从 URL fragment 取 token
- 密码只在内存明文：落库 `D1$`(DPAPI)/`M1$`(主密码派生密钥)/`L1$`(machine-id)；日志/响应/`.rdp`/命令行**不含密码**
- 启动密码：连续 5 次失败锁定（锁定分钟随 failures/5 递增，上限 60），计数与截止时间落库；门禁未解锁时业务接口返回 423，仅 `/api/state`、`/api/launch/*` 放行
- 提权拆分：主程序普通权限；只有 `shulian-helper.exe` 带 `requireAdministrator`，且只认白名单 op（`rdp_status`/`set_rdp_enabled`/`set_rdp_port`/`listen_port`/`elevation`），不接受任意命令
- 改端口事务顺序：先放行新端口 → 再写注册表 → 最后删旧规则；任一步失败回滚

## 文档

- 方案与兼容性规格：`docs/枢联-Rust重构方案.md`
- 界面截图：`docs/shots/`
