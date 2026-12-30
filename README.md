# Tolink（Rust 版）

**Tolink** —— Windows 远程桌面连接管理器。品牌寓意：**to be link**，让每一次远程连接都成为可靠的链路。

本仓库是 Tolink 的 **Rust 版本**：一套 Rust 代码产出四个产物，零 .NET 依赖，支持 Windows 与信创 Linux。

> 同一产品另有 **非 Rust 版本（.NET / WPF）**，两个版本并行维护、数据格式互通，详见下文「两个版本怎么选」。

| 产物 | 形态 | 平台 |
|---|---|---|
| `shulian.exe` | Tauri 2 桌面程序（内嵌本地服务 + 托盘 / 单实例 / 自启） | Windows x64（WebView2） |
| `shulian-server` | 本地服务 + 浏览器 UI（无桌面壳时的形态） | Windows / Linux x64 / Linux arm64 |
| `shulian-helper.exe` | 提权辅助进程（`requireAdministrator`，白名单 5 个操作） | Windows x64 |
| `StarCodeDevUpdater.exe` | 签名更新器（Ed25519 验签 + 流式 SHA-256） | Windows x64 |

> 可执行文件名沿用工程代号 `shulian-*`（历史上传链路对非 ASCII 文件名不稳定），产品名与界面均为 **Tolink**。

## 下载

| 版本 | 入口 | 适用 |
|---|---|---|
| **Rust 版（本仓库）** | [CodeCoreLab/tolink Releases](https://github.com/CodeCoreLab/tolink/releases) | 零 .NET 依赖；Windows x64 安装包 / 便携包；Linux x64、arm64 |
| **非 Rust 版（.NET / WPF）** | [CodeCoreLab/tolink-dotnet Releases](https://github.com/CodeCoreLab/tolink-dotnet/releases) | 需要 .NET 10 桌面运行时（精简版）或自带运行时（整合版）；仅 Windows |

Rust 版安装包：`tolink-<版本>-setup.exe`（安装到 `%LOCALAPPDATA%\StarCodeDev\tolink`，无需管理员权限）；
便携包：`tolink-<版本>-win-x64.zip`（解压即用）。两者均自带更新器，后续可自动升级。

## 两个版本怎么选

| | Rust 版（本仓库） | 非 Rust 版（.NET / WPF） |
|---|---|---|
| 运行时依赖 | 无（使用系统 WebView2，Win11 自带） | .NET 10 Desktop Runtime（精简版） |
| 平台 | Windows x64 · Linux x64 · Linux arm64 | 仅 Windows |
| 数据文件 | 与非 Rust 版**同一个 `data.db`**，可直接互相打开 | 同左 |
| 密码加密 | 兼容 `D1$`（DPAPI）/ `M1$`（主密码）/ `L1$`（machine-id）三种密文 | 同左 |
| 更新通道 | 本仓库 Release（`tool_id=tolink`），与非 Rust 版**互不影响** | `tolink-dotnet` 仓库 Release |
| 适用 | 想去掉 .NET 依赖、需要在信创 Linux 上运行 | 已在用 .NET 版、暂不迁移 |

两版的更新器读取各自的仓库，Rust 版上线**不会**推送给非 Rust 版用户；非 Rust 版可继续按原方式使用与升级。

## 功能

- 连接记录管理：增删改查、拖拽排序、双击直连、分组与分组级配置覆盖
- 远程桌面选项：分辨率 / 多显示器 / 颜色深度 / 音频 / 键盘 / 打印机 / 剪贴板 / 本地磁盘 / 体验与安全策略
- 凭据加密：`D1$`（DPAPI）/ `M1$`（主密码）/ `L1$`（machine-id）双形态可共存、可切换、可跨机迁移
- 启动密码：PBKDF2-SHA256（200,000 次）+ 定时比较，连续失败递增锁定
- 批量在线检测（20 路并发 TCP 探活）、批量连接、导出 `.rdp`（不含密码）
- 本机远程桌面服务管理：开关、改端口、自动维护防火墙规则（Windows 走 UAC 提权辅助进程；Linux 走 xrdp）
- 托盘常驻、单实例、开机自启、备份导出 / 导入
- **自动更新**：后台定期检查，也可在「设置 → 高级 → 软件更新」手动检查并一键更新；更新包经 Ed25519 签名与 SHA-256 校验

## 目录

```
crates/
  core/            平台无关：模型 / SQLite / 加密(D1$ M1$ L1$) / 探活 / .rdp / 业务门面 /
                   启动密码门禁 / server_ops（本机 RDP 管理事务 + helper 协议）
  server/          axum 路由 + 令牌鉴权 + 启动密码门禁(423) + rust-embed(ui) + 检查更新接口
  platform-win/    DPAPI(D1$)、CredWriteW、mstsc 拉起、注册表/netsh/GetTcpTable2、helper 客户端(runas)
  platform-linux/  xfreerdp（密码走 stdin /from:stdin）、machine-id 派生 L1$、xrdp 管理
  helper/          提权二进制（白名单 op + manifest requireAdministrator）
  updater/         StarCodeDevUpdater（验签 / 下载校验 / --check 检查 / --once 更新 / --apply 静默安装）
  tauri-shell/     Windows 桌面壳（独立 workspace）
ui/assets/          单页 UI（Shoelace 2.20 vendored + SortableJS；含简体中文语言包）
scripts/           发布打包：release_package.py + installer.nsi
docs/              设计方案与界面截图
```

## 本机构建 / 测试（Windows，GNU 工具链即可）

```bash
PATH="/c/mingw64/bin:$PATH" cargo test --workspace
PATH="/c/mingw64/bin:$PATH" cargo build -p shulian-server
SHULIAN_DB=/tmp/x.db ./target/debug/shulian-server.exe --port 0   # stdout 打 SHULIAN_URL http://127.0.0.1:<port>/#token=...
# 桌面壳（GNU 工具链可直接编译）
PATH="/c/mingw64/bin:$PATH" cargo build --release --manifest-path crates/tauri-shell/Cargo.toml
```

- 三平台产物（win-x64 / linux-x64 / linux-arm64）由 `.github/workflows/build.yml` 在 GitHub Runner 原生编译。

## 发布打包与自动更新

- 打包：`python scripts/release_package.py --version <x.y.z> --output-dir dist/release --payload-dir dist/runtime`，一次产出
  `tolink-<ver>-setup.exe`、`tolink-<ver>-win-x64.zip`、`update.json`、`update.json.sig`（提供 `--private-key` 时）、`SHA256SUMS.txt`。
- 更新通道：`tool_id=tolink`、`repository=CodeCoreLab/tolink`，安装目录 `%LOCALAPPDATA%\StarCodeDev\tolink`，
  与非 Rust 版（`xmdesktop`）的安装目录、配置、单实例互斥、更新清单**完全隔离**。
- 更新频道：安装包内 `release_tag` 固定为 `null`（跟随 `latest` 频道）；`--release-tag` 只写清单 `tag`，固定频道须显式用 `--channel-tag`（避免把安装包锁死在某个固定 Release tag 上）。
- 更新器行为：常驻模式拉起主程序并定期检查；发现新版本 → 下载 → 验签 + SHA-256 → 关闭安装目录内的业务进程 → 静默安装 → 自动重启。
  `--check` 只检查（供界面「检查更新」调用，不下载安装包），`--once` 检查一次有更新就装。
- CI：每次 push 自动构建并打未签名测试包（workflow artifact）；手动触发并勾选 `sign_release=true` 时，用仓库 Secret
  `STARCODEDEV_SIGNING_PRIVATE_KEY` 签名并发布正式 `v<version>` Release。

## 安全边界

- 服务只绑 `127.0.0.1`；所有 `/api/*` 要求 `X-Shulian-Token`（常量时间比较）；UI 从 URL fragment 取 token
- 密码只在内存明文：落库 `D1$`(DPAPI)/`M1$`(主密码派生密钥)/`L1$`(machine-id)；日志 / 响应 / `.rdp` / 命令行**不含密码**
- 启动密码：连续 5 次失败锁定（锁定分钟随 failures/5 递增，上限 60）；门禁未解锁时业务接口返回 423
- 提权拆分：主程序普通权限；只有 `shulian-helper.exe` 带 `requireAdministrator`，且只认白名单操作，不接受任意命令
- 更新包必须通过 Ed25519 签名（公钥随安装包下发）与 SHA-256 校验，否则拒绝安装并删除半成品

- 图标：应用界面、窗口/托盘、EXE、快捷方式与安装包统一使用 Lucide `link` 图标（ISC 许可）；原始 SVG、许可与来源见 `crates/tauri-shell/icons/`。

## 文档

- 设计方案与兼容性规格：`docs/枢联-Rust重构方案.md`
- 界面截图：`docs/shots/`
