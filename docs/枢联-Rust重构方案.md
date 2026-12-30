# 枢联（xmdesktop）Rust 重构方案 v1

> 2026-12-29 · 已定方向：① 全量 Rust（含更新器）② 提权拆分 ③ UI 复用现成组件库
> 状态：设计定稿待开工；代码骨架 `shulian-rs/crates/core` 已可编译、11 个单测通过、M1$ 密文与 Python/cryptography 交叉验证通过

## 1. 目标与产物矩阵

一条代码产四件（`crates/core` + `ui/` 一份）：

| 产物 | 形态 | 壳 | 运行时依赖 |
|---|---|---|---|
| `枢联.exe`（Win x64） | 桌面窗口 | Tauri 2 | WebView2（Win11 自带，Win10 检测后安装 bootstrapper） |
| `shulian-linux-x64` | 本地服务 + 浏览器 UI | 无壳（axum） | `xfreerdp`（FreeRDP 2/3） |
| `shulian-linux-arm64` | 同上 | 无壳 | 同上 |
| `StarCodeDevUpdater.exe` | 更新器 | 无壳 | 无（Rust 重写，Ed25519 验签） |

零 .NET 依赖。Linux 端不套 WebView：麒麟/UOS 的 WebKitGTK 4.1 版本不可控，走系统浏览器把未知数清零（与 prompt-forge / token-console 同构）。

## 2. Workspace 布局

```
shulian-rs/
├── Cargo.toml                 [workspace]
├── crates/
│   ├── core/                  ★ 平台无关（已落地 922 行 + 11 测试）
│   │   ├── model.rs           ConnectionItem / OnlineStatus / GroupOptions
│   │   ├── db.rs              SQLite（schema 与现版逐列一致）+ 迁移 + 备份导入导出
│   │   ├── crypto.rs          D1$/M1$/L1$ 三前缀 + PBKDF2 派生（主密码）
│   │   ├── rdp.rs             .rdp 生成 + 分组覆盖合并 + 分辨率解析
│   │   ├── probe.rs           批量探活（20 并发信号量，1.5s 超时）← 待写
│   │   └── service.rs         连接 CRUD / 排序 / 校验 ← 待写
│   ├── server/                axum 绑 127.0.0.1 + rust-embed(ui) + 会话 token
│   ├── platform-win/          #[cfg(windows)]：DPAPI / CredWriteW / mstsc / 注册表 / netsh / WinEvent 钩子
│   ├── platform-linux/        #[cfg(unix)]：machine-id 派生 L1$ / xfreerdp / xrdp 管理
│   ├── updater/               StarCodeDevUpdater（Rust，Ed25519 + SHA-256 验签 + 自替换）
│   └── tauri-shell/           Windows 外壳：托盘 / 单实例 / 自启 / 窗口
└── ui/                        单份 HTML+JS+CSS（嵌入 server，Tauri 指向 127.0.0.1:随机端口）
```

依赖方向严格单向：`core ← server ← platform-*`；`tauri-shell → server`。`core` 内不得出现 `#[cfg(windows)]`。

## 3. 兼容性硬事实（已在源码核实）

| 项 | 现版实现 | Rust 对齐方式 |
|---|---|---|
| `data.db` schema | `Connections(Id,Host,Port,UserName,Password,Remark,SortOrder,GroupName,LastConnectedAt,Protocol)` + `Settings(Key,Value)`，`schema.version=2` | 逐列同名建表 + 幂等 ALTER，老库直开不迁移 |
| `M1$` 密文 | `base64(nonce12 ‖ tag16 ‖ cipher)`，PBKDF2-HMAC-SHA256 200k（主密码派生） | 已实现；用 Python `cryptography` 生成的密文交叉解密通过（`crates/core/examples/xcheck.rs`） |
| `D1$` 密文 | `base64(DPAPI(plain, "RemoteDesktopPlus.Salt.v1"))`，CurrentUser | `platform-win` 用 `windows` crate `CryptProtectData/UnprotectData`，熵串逐字节一致 |
| 启动密码 | `base64(PBKDF2(pw, salt16, 200k, 32))` + FixedTimeEquals | `hash_launch_secret / verify_launch_secret` 已实现 |
| `.rdp` 键序 | full address → username → prompt for credentials → auth level → credssp → screen mode → desktopwidth/height → redirectclipboard → drivestoredirect → console | `build_rdp_content` 已实现，6 个单测固定键序/注入/盘符 |
| 凭据目标 | `TERMSRV/<host>`（mstsc 只认这个前缀） | `platform-win` 常量，写 `CredWriteW` |
| 临时 .rdp | `%TEMP%\RemoteDesktopPlus\<host>_<port>_<pid>_<seq>_<rand>.rdp`，UTF-16LE | 同名目录同名格式，UTF-16LE（mstsc 需要） |
| 探活 | TCP 连接，1.5s 超时，20 并发上限 | tokio + Semaphore(20) |

`M1$` 跨语言已实测，`D1$` 只能真机验证（需 Windows DPAPI，本机可测）。

## 4. 提权拆分（用户已定）

现版整个 exe `requireAdministrator`（连读数据库都要提权）。新版：

| 组件 | 权限 | 职责 |
|---|---|---|
| `枢联.exe` / `shulian-server` | **普通用户** | 全部连接管理、加密、探活、拉起 mstsc/xfreerdp |
| `shulian-helper.exe` | `requireAdministrator`（UAC 弹窗按次） | 只做三件事：读/改 `Terminal Server` 注册表（`fDenyTSConnections`/`PortNumber`）、netsh 防火墙规则、查询监听端口 |

调用协议：主程序 `ShellExecuteW` + `runas` 启动 helper，stdin 传 JSON 请求，stdout 回 JSON 结果；helper 校验调用方同目录签名/路径后执行，**不接受任意命令**（白名单 op：`rdp_status` / `set_rdp_enabled` / `set_rdp_port` / `listen_port`）。

副作用与收益：
- 安装包要多带一个 helper exe；NSIS 安装脚本与 `StarCodeDevUpdater` 自更新要管两个文件（更新器按清单多资产升级）
- 收益：UI/数据库/凭据操作不再要管理员，攻击面从「整个进程提权」缩到「一个只做注册表/netsh 的 helper」

## 5. 更新器 Rust 重写（用户已定）

现版 `StarCodeDevUpdater`（C#，726 行，Org.BouncyCastle Ed25519）。规格照抄：

- 配置 `ToolConfig`（`tool_id/version/repository/asset_prefix/public_key/…`）
- 拉 `{base}/releases/latest/download/update.json` + `update.json.sig`，验签载荷 = `tool_id\nversion\nasset\nsha256\nsize\n`
- 清单校验：`schema==1`、`asset == "{asset_prefix}-{version}-setup.exe"`、`size ≤ 4GiB`、版本严格 `x.y.z` 且大于当前
- 下载：流式 SHA-256 + 长度比对，不符即删文件；重定向上限 6 次；仅 HTTPS（允许 loopback 测试）
- 替换：旧版备份 → 覆盖 → 重启；失败回滚旧版并写日志
- Rust 依赖：`ed25519-dalek`、`sha2`、`reqwest`(rustls)、`serde_json`

## 6. UI 组件库选型（新增决策）

约束：Win 端 WebView2（Chromium 157，现代 CSS 全支持）；**Linux 端是麒麟/UOS 系统自带浏览器**（Firefox ESR 系 / 奇安信 Chromium，版本常落后 3~5 年）——同一份 UI 要在两边都能看。

实测两代候选（`npm` 包下载后逐文件 grep）：

| 项 | Web Awesome 3.16（Shoelace 继任） | Shoelace 2.20（已冻结） |
|---|---|---|
| 许可 | MIT（Core 免费，Pro 付费） | MIT |
| 维护 | 活跃（Fonticons 团队） | 官方声明 sunset、不接 PR |
| 组件数 | 81 | 58 |
| 现代 CSS 依赖 | `@layer`、`color-mix`×14、`oklch`×2、`:has()` | **0 命中**（chunks/components/themes 全扫） |
| 浏览器 API | ElementInternals 等 | ResizeObserver、可选链 |
| 体积（按需引入） | dist-cdn 全量 3.1MB 压缩包 | chunks 996K + components 897K + themes 82K；图标 4.2MB 可按需 |
| 老浏览器（FF78 / Chromium 80）| 主题 token 与层叠直接失效 | 可用 |

**结论：选 Shoelace 2.20 冻结版（MIT，vendored 进仓库 `ui/vendor/shoelace/`），只引用的组件打进 embed：**
- `button / input / textarea / select / option / checkbox / switch / dialog / dropdown / menu / menu-item / tab-group / tab / tab-panel / tag / tooltip / icon / spinner / dropdown / details / divider / skeleton / badge`
- 图标：不用它 4.2MB 全量图标，只拷用到的 10~15 个 SVG（复制/删除/刷新/加号/眼睛/警告/设置/搜索/上下箭头）
- 拖拽排序：`SortableJS 1.15`（45KB，MIT，无依赖）；不用 Shoelace 的无法满足「跨表行+分组长按」需求
- 主题：现版 `Colors.xaml` 设计令牌 1:1 映射成 CSS 变量（`--sl-color-primary-600: #2563EB` 等），保持蓝白外观与品牌一致

禁止项：不引 React/Vue（Vite/打包器都不上，纯 ES module + `rust-embed`）；不引 Tailwind（引入构建链，桌面端收益为零）。

## 7. 分期与验收

| 期 | 内容 | 验收（可运行检查） | 估时 |
|---|---|---|---|
| P0 骨架 | workspace + core（model/db/crypto/rdp/probe/service）+ 单测 | `cargo test -p shulian-core` 全绿；老 `data.db` 副本打开读出 1 条连接 | 2 日（core 已过半）|
| P1 服务层 | axum 路由（connections/connect/probe/settings/master/crypto）+ 会话 token + rust-embed 占位 UI | curl 走通 CRUD + 主密码解锁 + 探活；`127.0.0.1` 绑定断言 | 2 日 |
| P2 平台层 | platform-win（DPAPI/CredWriteW/mstsc/注册表/netsh）+ platform-linux（xfreerdp/L1$） | Win 真机连一次 RDP；`D1$` 老密文能解；Linux x64 产物 ELF 断言 | 3 日 |
| P3 UI | 连接列表/分组/设置/主密码对话框 + Shoelace 主题令牌 | 浏览器实测截图：新增→连接→探活→导出 .rdp | 3 日 |
| P4 壳与提权 | tauri-shell 托盘/单实例/自启 + shulian-helper + 安装脚本 | 非管理员启动 → 改端口弹一次 UAC → 注册表生效 | 2 日 |
| P5 更新器 | updater crate + CI 签名清单对接 | 现有 `update.json` 验签通过；篡改签名被拒 | 1.5 日 |
| P6 CI/发布 | GitHub Actions 双平台（windows-latest + ubuntu-24.04 + ubuntu-24.04-arm）| 三产物齐、smoke 探活 200、arm64 ELF 断言 | 1 日 |

总计 ≈ 14.5 人日。P0 已完成约 40%（core 922 行/11 测试）。

## 8. 不做清单（v1）

- 不保留 WPF 版双轨（重写后旧版冻结，只留 `data.db` 读兼容）
- 不内嵌 FreeRDP 库（Linux 走 CLI 拉起 xfreerdp）
- Linux 端不做托盘（守护模式 + XDG autostart + 浏览器面板）
- 不迁移 `StarCodeDevUpdater` 的 `STARCODEDEV_UPDATE_BASE_URL` 之外的非标准配置
- 不做多协议（SSH/VNC 内嵌）——沿用现版边界

## 9. 风险

| # | 风险 | 缓解 |
|---|---|---|
| 1 | 本机缺 VS Build Tools（Tauri 2 要 MSVC 链接器，现在只有 GNU target + MinGW gcc） | P4 前装 Build Tools 或全程用 GNU target 试跑；已在 README 记两条路径 |
| 2 | 麒麟浏览器不支持 ES module 的 `import` map | Shoelace 走相对路径 ES module，不用 import map |
| 3 | DPAPI 密文跨机/跨用户失效（现版已知） | 保持同语义；文档中写明 D1$ 不跨机 |
| 4 | 提权 helper 被滥用 | 白名单 op + 同目录校验 + 不接任意命令 |
| 5 | WebView2 在旧 Win10 缺失 | 安装包内置 Evergreen Bootstrapper，启动前检测 |


## 10. 进度（2026-12-30 更新）

| 期 | 状态 | 证据 |
|---|---|---|
| P0 core | 完成 | 1660 行；core 13 单测 + 4 db 集成 + 6 service 集成全绿 |
| P1 服务层 | 完成 | crates/server：axum 16 路由 + 令牌鉴权 + rust-embed UI；HTTP 集成测试 5 条（鉴权/密码不回显/导出不含密码/后台缺失报 502/路径穿越） |
| P2 Windows 平台层 | 完成 | crates/platform-win：DPAPI(D1$) + CredWriteW/DeleteW + mstsc 拉起 + 引用计数延迟清理；D1$ 旧密文实测解开（examples/d1check，明文 11 字符，不回显）；5 测试全绿 |
| P3 UI | 完成（最小可用） | Shoelace 2.20 vendored（cdn 自包含版 2.2MB）+ SortableJS + Colors.xaml 令牌映射；连接列表/筛选/分组/新建编辑/拖拽排序/设置页/主密码对话框；Chrome 无头截图验证 0 报错 0 404 |
| P4 Tauri 壳 + helper | 未做 | 需 MSVC Build Tools（CI windows-latest 自带 VS，本地没有） |
| P5 更新器 Rust 化 | 未做 | 规格见 §5 |
| P6 CI | 已写 | .github/workflows/build.yml：windows-latest 跑 test；win-msvc / linux-x64 / linux-arm64 三 runner 原生编译 + readelf 断言 + win 冒烟（healthz 200 / 无令牌 401 / 带令牌 200） |

### 已完成件的事实

- 全 workspace 测试 33 用例全绿（GNU target 本机可编：`PATH=/c/mingw64/bin:$PATH cargo test --workspace`）
- shulian-server 冒烟：/healthz 200、无令牌 401、带令牌 200、静态 UI 200、/favicon.ico 204
- UI 坑位：ui/vendor/shoelace 必须用 CDN 自包含版（dist 版含 lit 裸导入，浏览器加载就报错）；图标在 ui/vendor/shoelace/assets/icons/（20 个），data-shoelace 属性指向 /assets/vendor/shoelace

### 遗留（下一步）

| # | 事项 | 说明 |
|---|---|---|
| 1 | Tauri 壳 | 需要 MSVC Build Tools，本地缺；CI runner 上有 |
| 2 | shulian-helper 提权进程 | 白名单 op + runas，未写 |
| 3 | updater crate | Ed25519 验签 + 流式 SHA-256，规格见 §5，未写 |
| 4 | Linux platform crate | machine-id 派生 L1$ 已有（AesLocalProtector）；xfreerdp 拉起未写 |
| 5 | 启动密码（launch secret） | core 有 hash/verify + Settings 键，API/UI 未接 |
| 6 | 本机远程桌面页 | UI 占位，helper 未接所以只显示提示 |

## 11. 全量完成（2026-12-30）· CI 已绿

**GitHub Actions run 52583587367：4 个 job 全 success**（test + build-win-x64 / linux-x64 / linux-arm64）

| 产物（CI 实测） | 大小 |
|---|---|
| `shulian-server-win-x64.exe` | 5.0 MB |
| `shulian-helper-win-x64.exe`（已断言 `requireAdministrator`；server 断言「无」） | 2.0 MB |
| `StarCodeDevUpdater-win-x64.exe` | 2.6 MB |
| `shulian-win-x64.exe`（Tauri 2 壳，windows-latest 编出） | 14 MB |
| `shulian-server-linux-x64` / `-linux-arm64` | 6.4 MB（ELF64 X86-64 / AArch64 断言过；不动态链 sqlite） |
| `shulian-helper-linux-x64` / `-linux-arm64` | 676 KB |

冒烟（win-x64，双会话）：`smoke OK: healthz 200 / 401 / 200 / 重启门禁 423 -> 解锁 200`

| 项 | 状态 | 证据 |
|---|---|---|
| 启动密码门禁 | 完成 | core `service_launch.rs`（5 次失败锁定、累计递增、落库持久）+ server `/api/launch/*` 与 423 门禁 + UI 门禁框；`launch_tests` 6 + `launch_http_tests` 6 全绿；门禁在重启新会话下拦截业务接口由 `gate_blocks_business_routes_in_new_session` 固定 |
| 本机 RDP 管理（提权） | 完成 | core `server_ops.rs`：事务式改端口（先放行新端口→改注册表→删旧规则，失败回滚，8 单测）；platform-win `server_admin.rs`（注册表/netsh/GetTcpTable2/is_elevated，4 单测）；`crates/helper` 独立提权进程（requireAdministrator manifest 已验证嵌入，白名单 5 op）；`helper_client.rs` 以 runas 拉起、UAC 取消报 1223 明确错误；server `/api/local-rdp/*` + UI「本机远程桌面」页 |
| Linux 平台层 | 完成（交叉编译校验在 CI） | `crates/platform-linux`：xfreerdp 参数构造（`/from:stdin` 传密、参数面零密码、`/drive:` 仅绝对路径）7 单测；machine-id L1$；server 在非 Windows 编译时自动接 xfreerdp 拉起 |
| 更新器 Rust 化 | 完成 | `crates/updater`：Ed25519 验签（载荷 `tool_id\nversion\nasset\nsha256\nsize\n`）+ 清单校验 + 流式 SHA-256 下载（超长即断、失败删档）+ `--apply` 静默安装（`/S /D=` 最后一项无引号）；11 单测 + 2 本地 HTTP 端到端（验签通过/篡改被拒/哈希不符删档） |
| Tauri 壳 | 完成（本机 GNU 可编，CI MSVC 出包） | `crates/tauri-shell`（独立 workspace，exclude）：单实例/托盘/关窗隐藏/内嵌 server 随机端口+token；本机 `cargo build` 过（debug 264MB，未 strip） |
| CI | 已升级 | `.github/workflows/build.yml`：test → 三平台 build（server+helper+updater；win 另编 shell）→ manifest 断言（helper 有 requireAdministrator / server 无）→ 冒烟（healthz 200 / 401 / 200 / 门禁 423→解锁 200）→ 产物 |
| 全量测试 | 78 用例全绿 | `cargo test --workspace`：22+4+6+6+7+9+5+6+11+2 = 78（helper bin `test=false`，其协议测试在 core） |

> CI 首轮 build-win-x64 失败：冒烟在「设置启动密码」后同一会话里断言 423，而语义是设置后本会话放行（与现版一致）→ 改为重启服务（新会话）后再验 423→解锁 200，代码未改。第二轮全绿。


### 实测事实（本机）

- 现版 `data.db`（D1$ 旧密文）Rust 直接解开（早前 `examples/d1check` 已验）
- `shulian-server` 本机：`/api/local-rdp/status` 返回 `{enabled:true, port:3389, listening:true, elevated:false}`（只读不弹 UAC）
- 启动密码：设置后业务接口 423 `{"code":"launch_locked"}`，解锁后 200
- `shulian-helper.exe` 已嵌 `requireAdministrator`（grep 二进制命中），非提权会话无法执行（os error 740）——提权拆分生效

## 12. 回归 / 冒烟 / 功能测试（2026-12-30，本机真实进程 + 无头 Chrome）

| 层 | 范围 | 结果 |
|---|---|---|
| 回归 | `cargo test --workspace`（core 22+4+6+6 / platform-linux 7 / platform-win 9 / server 5+6 / updater 11+2） | **78/78 通过** |
| 冒烟 | 真实 `shulian-server.exe`：启动行 / healthz 200 / 无令牌 401 / 错令牌 401 / 设置启动密码本会话放行 / 重启后 state 200 且业务 423（connections、settings、写入）/ 错密码 400 remaining=4 / 解锁 200 / 解锁后业务 200 | **16/16 通过** |
| 功能（HTTP） | 鉴权矩阵 7 路由×2、静态资源+路径穿越+405/404、连接 CRUD / 11 项输入校验边界 / 空密码保留原密文 / 新密码重加密 / 重排 / 删幂等、.rdp 导出（键序、无密码、全局+分组覆盖、CRLF 注入清洗、空分辨率全屏）、settings 读回与非法 sort_mode、probe 全量与 ids 过滤、local-rdp 只读状态与端口校验、启动密码完整状态机（设置→改密→旧密失效→5 次锁定 60s→锁定期拒绝正确密码/改密→落库重启仍锁→到期解锁清计数→移除→重启无门禁）、40 并发新建 / 40 并发读 / 20 并发 probe | **117/117 通过** |
| 功能（UI，无头 Chrome 159） | 首屏、新建×2、空主机拦截、文本/分组筛选、编辑回填（密码不回显）、探活扫描、设置回填+保存回读、启动密码设置 UI 态切换、本机远程桌面页与 API 一致+非法端口拦截、删除、重启后门禁弹窗→空密码/错密码（剩余次数）→正确密码解锁→列表与设置回填、无令牌提示；全程 console 0 error、非预期 4xx = 0 | **44/44 通过** |

### 本轮发现并修复的真实缺陷（commit `6227318`，CI run 52592017872 全绿）

- **冷启动竞态导致启动密码门禁不弹**：`app.js` 是同步脚本，Shoelace 组件为 `type=module` 延迟注册；`loadState()` 快于 `sl-dialog` 注册时 `dlg.show is not a function`，异常被 `main()` 的 catch 吞成 toast，首屏停在「加载中…」，门禁框不出现。
- 修复：启动前 `waitComponents()`（`customElements.whenDefined("sl-dialog")` 与 3s 超时竞速）+ 所有对话框统一走 `dlgShow/dlgHide`（组件未升级时用 `open` 属性 + `display` 兜底）。
- **故障注入证明断言有效**：阻断 `dialog.js` 注册 → 旧版必现 `初始化失败：dlg.show is not a function` 且门禁不可用；新版正常弹出门禁并解锁。
- 测试脚本：`E:/WorkBuddy/2026-12-29-22-43-40/_e2e/`（smoke.py / functional_api.py / functional_ui.py / inject_race2.py / dbg_gate*.py），不入公开仓库。

### 未覆盖（需真机人工）

- UAC 弹窗实际点击、管理员下改端口（注册表 + netsh）真机验证——本机会话 elevated:false，自动化不点 UAC。
- 主密码「设置」无 API/UI 入口（当前仅 core 有 set_master_secret / remove_master_secret，server 只暴露 unlock 与 lock 两个接口）；本轮仅验证未配置时 unlock 返回 400。
- Tauri 壳 shulian.exe 仅 CI 编译带过，未做桌面交互测试；Linux 版本未在真机跑（CI 编译 + readelf 断言通过）。


## 13. 第二轮补齐与真机验证（2026-12-30 上午）

### 13.1 补齐项（对照原版 xmtool v2.1.4 审计后遗留）

- **备份导出 / 导入**：`GET /api/backup/export`（`VACUUM INTO` 一致快照，附件下载）与 `POST /api/backup/import`（整库覆盖，32MB 上限）。
  `Database::replace_from_backup`：先复制 staging 校验（SQLite 魔数 + Connections/Settings 表 + `PRAGMA quick_check`）→ 关连接 → 清 `-wal/-shm` → 备份 `.db.bak` → 原子 rename → 重开跑迁移；任一步失败用 `.bak` 回滚。
  `Repo::import_backup` 导入后清空会话级主密码密钥并重置启动密码门禁态。UI 设置页「高级」页签新增数据备份卡（导出触发下载 / 导入选文件 + 确认框）。
- **esc_to_tray 真正生效**：Tauri 壳页面初始化脚本监听 Esc（排除输入控件与已打开的 `sl-dialog`）→ IPC `hide_main_window`；因页面源是 `http://127.0.0.1:<port>`（remote origin），新增 `crates/tauri-shell/capabilities/default.json` 声明 remote urls 与 `allow-hide-main-window`，`build.rs` 用 `AppManifest::commands(["hide_main_window"])` 生成应用级权限；**只放行这一个命令**。
- **Linux 本机远程桌面**：`local-rdp/status` 增加 `platform` 字段；UI 按平台切换文案（Windows=注册表/UAC/helper，Linux=xrdp.ini/systemd/ufw），改端口/启停后轮询等监听收敛（8s），不再误报「未监听」。
- 原版剩余项「导出 .rdp 的另存为对话框」：浏览器下载已可用，无原生另存框（Web 边界，不做）。

### 13.2 测试结果（本机 + 测试机）

| 层 | 结果 |
|---|---|
| `cargo test --workspace` | **98/98**（core 新增 2 个 `replace_from_backup` 测试；server 的 `feature_tests` 8 项含备份 HTTP 往返与门禁重关） |
| `crates/tauri-shell` | **3/3** ACL 测试（loopback remote 放行 / 外域拒绝 / 未登记命令拒绝）；**故障注入**：删掉 capability 的 `remote.urls` 后 loopback 用例必红，恢复即绿 |
| 本机冒烟 | **16/16** |
| 本机 API 功能 | **120/120**（新增 `platform` 字段断言） |
| 本机 UI 端到端 | **60/60** + 新增备份流程 **12/12**（导出→删一条→导入恢复 2 条→`.db.bak` 落盘→密文可解→带启动密码的库导入后门禁重弹） |
| 测试机 10.129.145.20（真 xrdp 0.9.24 + systemd + ufw） | 接口层 **18/18**：status 反映真状态、改端口 3390（xrdp.ini 改、systemctl restart、真监听 3390、ufw 放行新端口删旧规则）、改回 3389、停/起服务、端口 0 → 400 且不动配置；UI 层 **7/7**（经 SSH 隧道无头 Chrome 页面改端口/开关，系统侧状态与页面一致，console 0 error） |

### 13.3 真机暴露并修掉的缺陷

1. **Linux 页文案错**：页面写「会弹一次 UAC」「改注册表」→ 改为按 `platform` 字段分平台文案。
2. **改端口后页面短暂显示「端口 3390 未监听」**：xrdp/systemd 重启有 1~2s 延迟，页面立刻刷新拿到旧监听态 → 增加 `waitLocalRdp` 轮询收敛，失败时不再覆盖错误 toast。
3. **测试脚本坑**：Windows `cmd` 下 `^` 转义把 `grep -m1 ^port=` 变 `port=`，命中注释行 → 改拉回本地解析；ufw 断言把「基线无 3389 规则」当期望，实际算法是「放行目标端口」，改断「无 3390 残留且 3389 已放行」。

### 13.4 仍未覆盖

- NSIS 安装包 / `update-config.json` / `.sig` 发布签名链（未接）。
- Tauri 壳真机交互（关闭到托盘、最小化到托盘、置顶、Esc 隐藏、`--silent` 自启）——本机无 MSVC 且 GUI 不能从会话直启；仅 ACL 层与编译验证。
- Windows 版 UAC 真机点击（上一轮已用 runas 静默提权验证过 helper 调用与回滚）。

## 14. 第三/四轮全链路审计加固（2026-12-30）

### 14.1 服务端与核心

- **锁态细分**：`ApiError` 统一 JSON（`error`/`status`/`code`）——`NotFound`→404；`CryptoError::Locked`→409 `code:"master_locked"`；启动门禁 423 `launch_locked`、锁定期 423 `locked` 互不混淆；DB 错误 500 用通用文案，不回显 SQL/路径；`lock_repo` 处理 Mutex 中毒不 panic。
- **主密码策略**：`Repo::ensure_encrypt_allowed`——已设主密码但未解锁时禁止写入非空新密码（防混入 `D1$`/`L1$` 造成换机不可解）；允许空密码改元数据。`/api/master/set` 全流程（设置/改密/移除需原密码）。
- **门禁**：`/api/session/lock` 调 `repo.lock_all()`；门禁未解锁时 `/api/state.count = 0`。
- **设置校验**：`normalize_resolution`（空串→`1920*1080`，保留 `全屏` 与 `1920x1080` 原分隔符，宽高 200–16384）、`AuthLevel` 0–2、盘符白名单、`advanced` PATCH 合并（兼容 camel/snake→PascalCase）、`save` 12 键单事务；`load` 对脏值 clamp。
- **分组**：`GET /api/groups`；`GET/PUT /api/groups/{name}`；空组名/超长/非法分辨率校验；`set_group_override` 落盘 PascalCase 并大小写无关去重。
- **备份**：导出一致快照走当前连接 `VACUUM INTO`、唯一临时名、`no-store`；导入 `replace_from_backup` 在关连接前生成 `.db.bak`，staging 只读校验（16 字节头/表/`quick_check`），失败回滚；`repair_credential` 按 `cleared` 如实返回。
- **HTTP 安全**：`nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；`.rdp` 导出带 `Content-Disposition` 安全文件名；`local-rdp/port` 统一 i64 校验与中文 400。
- **CLI/进程**：非法参数 exit 2、`--help`；Ctrl+C/SIGTERM 优雅关闭；`--open` 打开含 `#token=` 的完整 URL。
- **本机远程桌面写操作串行化**：`AppState.local_admin_lock` 互斥，避免并发改端口/启停交错。

### 14.2 平台层

- **Linux xrdp**：`parse_ini_port`/`write_ini_port` 只读写 `[Globals]`、跳注释、去重 `port=`、保留权限原子替换；`ufw` 放行新端口/删旧规则；改端口失败回滚 ini+ufw+重启并 5s 内确认监听；`set_enabled` 校验 root 与 `xrdp.ini`，启停后轮询 `is-active`/端口收敛（8s）。
- **xfreerdp**：映射 `/bpp`、`/multimon`；独立线程 `child.wait()` 回收防 zombie。
- **本机密钥**：Linux 缺 machine-id 时生成并持久化 0600 随机 ID（`~/.config/shulian/local-key-id`），替换固定弱占位串。
- **Windows**：仅密码与用户名均非空才写/删系统凭据；helper 客户端 128-bit 随机临时名 + `create_new`、超时才 `TerminateProcess`、清理临时文件。

### 14.3 前端与 Tauri 壳

- UI 重写交互：跨筛选 `selectedIds` 与全选/半选态；`tryEnter/exitEnter` 防重入（门禁/主密码/保存/解锁/本机服务）；`master_locked` 弹主密码框而非启动门禁；门禁 423 分流 + 倒计时；分辨率预设与输入框双向同步；`.rdp` 下载 UTF-16LE(BOM)；双击行连接。
- Tauri 壳：`on_settings_changed` 实时应用置顶/托盘/自启；`close_to_tray=false` 关窗退出；Esc 脚本排除输入控件与已打开对话框，捕获 Promise 拒绝。

### 14.4 更新器加固（`crates/updater/src/net.rs`）

- `validate_url` 改用标准 URI 解析：拒控制字符/空格/反斜杠/userinfo；https 必须有 host；http 仅精确 `127.0.0.1`/`localhost`/`::1`。
- 关闭 ureq 自动跳转，`follow_checked` 手动逐跳（≤6），每条 `Location` 重新校验并规范化（`../`/`./`/`?query`/`#fragment`/协议相对/绝对路径；其他 scheme 拒绝；禁 HTTPS→HTTP 降级）。

### 14.5 测试清理

- `cleanup_test_files` + `TestApp` Drop 夹具：先释放 Router/AppState 再删测试库，Windows 不再残留 `shulian-*.db` 等临时文件。

### 14.6 验证

- `cargo test --workspace`：**116 passed / 0 failed**；`cargo clippy --workspace --all-targets -D warnings` 0 警告；`crates/tauri-shell` 测试 5/5。
- 本机真实进程：冒烟、API 功能、UI 端到端（含备份往返、真实凭据管理器修复）、`ui_extra_test.py` 全部通过。
- Linux 跳板机 `139.199.174.201`：原生 release 编译 + core/platform-linux 单测 + hardening + 新二进制冒烟/API + UI 分段（14+5）通过；测试机 `10.129.145.20`：真 xrdp 改端口/启停/回滚回归通过。
- CI：run `52664199075`、`52661747218`、`52670522237`、`52672706054` 四个 job（test + 3 平台 build）全绿。

## 15. 更新链补全与发布打包（2026-12-30 下午，commit `5569d40` / `5ed19cc`）

### 15.1 新查出的缺陷与修复

1. **更新器只管下载不管拉起/关进程**：Rust 版 `StarCodeDevUpdater.exe` 未使用 `cfg.executable`、`launch_on_start`、`processes`，既不启动主程序，也不在覆盖前关闭已运行进程（`shulian.exe` 关窗默认只进托盘，不退出进程会导致覆盖失败）。
   修复：新增 `crates/updater/src/proc.rs`（`launch_app` / `close_app` / `path_under_dir`），安装前先向安装目录内目标进程发 `WM_CLOSE`（6s 宽限）再 `TerminateProcess` 兜底；只处理 exe 实际路径位于安装目录内的进程，不误杀别处同名程序。升级完成后由安装阶段拉起 `StarCodeDevUpdater.exe`，再自动拉起新版 `shulian.exe`。
2. **NSIS `/D=` 含空格被忽略**：`std::process::Command::arg` 自动给含空格参数加双引号，NSIS 约定 `/D=` 不能带引号，导致带空格路径被忽略、误装默认目录。修复：Windows 改用 `CommandExt::raw_arg` 原样拼接。
3. **卸载/升级按 `payload-manifest.txt` 删文件失效**：Python `write_text` 在 Windows 把 `\n` 写成 CRLF，NSIS `StrCpy $1 $1 -1` 只砍掉 `\r`，删的是不存在的带 CR 文件名。修复：脚本强制 `write_bytes` 写 LF；NSIS 同时剥离尾部 `\r`/`\n`，并在卸载时清理 `payload-manifest.txt`。
4. **CI 产物文件名与运行时契约不符**：`helper_client.rs` 固定找同目录 `shulian-helper.exe`，CI 原 `dist` 拷贝名是 `shulian-helper-win-x64.exe` 且未带 `WebView2Loader.dll`。修复：CI 组装 `dist/runtime/`（全部为运行时真实文件名）并纳入安装包/便携 zip。
5. **多实例/无黑框**：更新器 release 改 `windows_subsystem = "windows"`（无黑框），CLI 诊断模式 `AttachConsole` 回显；常驻模式加 `Local\StarCodeDev.<tool_id>` 命名互斥；新增 `--once`（查一次有新版就装）；`--check` 纯诊断不安装。

### 15.2 隔离与发布参数

- `tool_id=shulian`：安装目录 `%LOCALAPPDATA%\StarCodeDev\shulian`、日志目录、单实例互斥均独立于原版 `xmdesktop`；`processes` 默认 `["shulian.exe", "shulian-server.exe"]`（只关安装目录内进程，不会关掉旧版 `枢联.exe`）。
- 默认发布仓库 `CodeCoreLab/shulian`，`asset_prefix=shulian`，清单文件 `xmdesktop` 公钥沿用现有 Ed25519 公钥。
- 正式签名发布需先在 `CodeCoreLab/shulian` 添加 `STARCODEDEV_SIGNING_PRIVATE_KEY` Secret（对应公钥的 32 字节 Base64 私钥）；在此之前手动触发 CI 默认 `sign_release=false`（dry-run，产未签名安装包与 zip，挂 `test-build-<run_id>` 预发布 Release，不会被更新器当成正式 latest）。

### 15.3 验证

- `cargo test --workspace`：**120/120 通过**；`cargo clippy --workspace --all-targets -D warnings`：0 警告。
- 新增测试：`close_app` 真进程测试（安装目录 A 进程被关闭、目录 B 同名进程保留）+ `proc` 3 项单测。
- **真实端到端自动升级**（带空格安装路径 `inst space`、一次性 Ed25519 密钥签名、本地 HTTP 提供 v1.0.1 包）：
  v1 静默安装 → 启动常驻更新器自动拉起 v1 业务进程 → 发现 v1.0.1 → 验签+SHA-256 下载 → 关闭业务进程与更新守护 → NSIS `/S` 覆盖（含清理 v1 专属 `old-only.dll`）→ 自动拉起新版更新器与 v2 业务进程 → `data.db` 用户表数据完整保留。全部断言通过。
- 卸载实测：应用文件、`Uninstall.exe`、`payload-manifest.txt` 全部删除，`data.db` 等用户数据保留。
- 本机老库实测：桌面原版 `data.db`（含 1 条 `D1$` 密文连接 `ris-yw.gf.com.cn:3389`）用 Rust server 读取、改备注（密码留空）、导出 `.rdp` 全部正常，原 `D1$` 密文逐字节保留。

