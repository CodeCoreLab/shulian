/* 枢联前端：原生 JS + Shoelace Web Components（无构建链）。
   令牌从 URL fragment `#token=<hex>` 取（不进服务端访问日志），所有 /api 请求带 X-Shulian-Token。 */

const TOKEN = (() => {
  const m = location.hash.match(/token=([0-9a-fA-F]+)/);
  return m ? m[1] : "";
})();

/** @type {any[]} */ let connections = [];
/** @type {any} */ let state = { master_configured: false, unlocked: false, count: 0, version: "" };
let editingId = null;
let currentGroup = null;
let sortable = null;

const $ = (id) => document.getElementById(id);

/** 等待 Shoelace 组件注册完成（模块脚本延迟执行，app.js 是同步脚本先跑）。
 *  不等待时冷启动会撞上 sl-dialog 未定义 → dlg.show is not a function。 */
async function waitComponents(timeoutMs = 3000) {
  if (customElements.get("sl-dialog")) return;
  await Promise.race([
    customElements.whenDefined("sl-dialog"),
    new Promise((resolve) => setTimeout(resolve, timeoutMs)),
  ]);
}

/** 对话框显示/隐藏：组件已升级用自带的 show()/hide()，未升级时退回 hidden 属性兜底。 */
function dlgShow(sel) {
  const dlg = $(sel);
  if (typeof dlg.show === "function") { dlg.show(); return; }
  dlg.setAttribute("open", "");
  dlg.hidden = false;
  dlg.style.display = "block";
}
function dlgHide(sel) {
  const dlg = $(sel);
  if (typeof dlg.hide === "function") { dlg.hide(); return; }
  dlg.removeAttribute("open");
  dlg.hidden = true;
}

async function api(method, path, body) {
  const opts = { method, headers: { "X-Shulian-Token": TOKEN } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (res.status === 423) {
    // 启动密码门禁：任何业务接口被拦截 → 弹解锁框
    showGate();
    throw new Error("launch_locked");
  }
  if (!res.ok) {
    const msg = (data && data.error) ? data.error : `HTTP ${res.status}`;
    const err = new Error(msg);
    err.data = data;
    throw err;
  }
  return data;
}

function toast(msg, ms = 2200) {
  const t = $("toast");
  t.textContent = msg;
  t.style.display = "block";
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.style.display = "none"; }, ms);
}
/** 错误提示：与普通 toast 相同，但记下标记，后续逻辑可避开覆盖成功提示。 */
function toastErr(msg, ms = 3200) {
  toast(msg, ms);
  toast._err = true;
}

function relTime(unixSec) {
  if (!unixSec) return "从未";
  const diff = Date.now() / 1000 - unixSec;
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// ---------- 渲染 ----------

function renderRows() {
  const q = ($("filter").value || "").trim().toLowerCase();
  const g = $("groupFilter").value || "";
  const list = connections.filter((c) => {
    const hitQ = !q || [c.host, c.user_name, c.remark, c.group_name].some((v) => (v || "").toLowerCase().includes(q));
    const hitG = !g || c.group_name === g;
    return hitQ && hitG;
  });

  const body = $("rows");
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="10" class="empty">${connections.length ? "无匹配记录" : "暂无连接记录"}</td></tr>`;
    return;
  }
  body.innerHTML = list.map((c) => `
    <tr data-id="${c.id}">
      <td class="pick"><input type="checkbox" class="row-pick" data-pick="${c.id}" title="勾选后批量连接"></td>
      <td class="drag-handle" title="拖动排序">⋮⋮</td>
      <td><span class="dot ${c._status || "unknown"}"></span>${c._status === "online" ? "在线" : c._status === "offline" ? "离线" : "未测"}</td>
      <td class="host">${esc(c.host)}</td>
      <td>${c.port}</td>
      <td>${esc(c.user_name)}</td>
      <td>${c.group_name ? `<sl-tag size="small">${esc(c.group_name)}</sl-tag>` : ""}</td>
      <td class="remark">${esc(c.remark)}</td>
      <td>${relTime(c.last_connected_at)}</td>
      <td>
        <sl-button size="small" variant="primary" data-act="connect">连接</sl-button>
        <sl-dropdown data-act="more">
          <sl-icon-button slot="trigger" size="small" name="three-dots-vertical" label="更多"></sl-icon-button>
          <sl-menu>
            <sl-menu-item data-act="edit">编辑</sl-menu-item>
            <sl-menu-item data-act="group">组设置…</sl-menu-item>
            <sl-menu-item data-act="rdp">导出 .rdp</sl-menu-item>
            <sl-menu-item data-act="repair">修复凭证</sl-menu-item>
            <sl-menu-item data-act="delete">删除</sl-menu-item>
          </sl-menu>
        </sl-dropdown>
      </td>
    </tr>`).join("");

  // 仅在手工排序模式允许拖拽
  if (sortable) { sortable.destroy(); sortable = null; }
  if (state.sort_mode !== "recent") {
    sortable = Sortable.create(body, {
      handle: ".drag-handle", animation: 150, ghostClass: "sortable-ghost",
      onEnd: async () => {
        const ids = [...body.querySelectorAll("tr[data-id]")].map((tr) => Number(tr.dataset.id));
        try { await api("POST", "/api/connections/reorder", { ids }); await loadConnections(); toast("排序已保存"); }
        catch (e) { toast("排序失败：" + e.message); }
      },
    });
  }
}

function renderGroups() {
  const groups = [...new Set(connections.map((c) => c.group_name).filter(Boolean))].sort();
  const sel = $("groupFilter");
  const cur = sel.value || "";
  sel.innerHTML = `<sl-option value="">全部分组</sl-option>` +
    groups.map((g) => `<sl-option value="${esc(g)}">${esc(g)}</sl-option>`).join("");
  if (groups.includes(cur)) sel.value = cur;
}

function renderTopbar() {
  $("ver").textContent = "v" + (state.version || "0.1.0");
  $("pageMeta").textContent = `${state.count} 条记录`;
  $("btnUnlock").hidden = !state.master_configured || state.unlocked;
  $("btnLock").hidden = !state.unlocked;
  $("lockState").textContent = !state.master_configured
    ? "主密码：未配置"
    : state.unlocked ? "主密码：已解锁" : "主密码：未解锁";
}

// ---------- 数据 ----------

async function loadState() {
  state = await api("GET", "/api/state");
  renderTopbar();
}

async function loadConnections() {
  connections = await api("GET", "/api/connections");
  renderGroups();
  renderRows();
}

const RESOLUTION_PRESETS = ["全屏","1024*768","1280*720","1366*768","1440*900","1600*900","1680*1050","1920*1080","1920*1200","2560*1440","3840*2160"];
let settingsCache = null;

function renderResolutionPresets() {
  const sel = $("setResolutionPreset");
  const cur = sel.value || "";
  sel.innerHTML = `<sl-option value="">自定义</sl-option>` +
    RESOLUTION_PRESETS.map((r) => `<sl-option value="${esc(r)}">${esc(r)}</sl-option>`).join("");
  if (RESOLUTION_PRESETS.includes(cur)) sel.value = cur;
}

async function loadSettings() {
  const s = await api("GET", "/api/settings");
  const d = s.defaults;
  settingsCache = d;
  const a = d.advanced || {};
  $("setResolution").value = d.resolution || "";
  renderResolutionPresets();
  $("setResolutionPreset").value = RESOLUTION_PRESETS.includes(d.resolution) ? d.resolution : "";
  $("setRedirectDrive").checked = !!d.redirect_drive;
  $("setDriveLetter").value = d.local_drive_letter || "*";
  $("setClipboard").checked = !!d.redirect_clipboard;
  $("setConsole").checked = !!d.force_console;
  $("setSortMode").value = d.sort_mode || "manual";
  $("setCloseToTray").checked = d.close_to_tray !== false;
  $("setMinimizeToTray").checked = d.minimize_to_tray !== false;
  $("setEscToTray").checked = !!d.esc_to_tray;
  $("setTopmost").checked = !!d.topmost;
  $("setAutoStart").checked = !!d.auto_start;
  // 17 个 mstsc 原生项（4 个 Disable* 在界面上取反成正向「显示效果」）
  $("advUseMultiMon").checked = !!a.UseMultiMon;
  $("advColorDepth").value = String(a.ColorDepth ?? 32);
  $("advShowConnectionBar").checked = a.ShowConnectionBar !== false;
  $("advAudioMode").value = String(a.AudioMode ?? 0);
  $("advKeyboardHook").value = String(a.KeyboardHook ?? 2);
  $("advRedirectPrinters").checked = a.RedirectPrinters !== false;
  $("advShowWallpaper").checked = !a.DisableWallpaper;
  $("advAllowFontSmoothing").checked = a.AllowFontSmoothing !== false;
  $("advAllowDesktopComposition").checked = a.AllowDesktopComposition !== false;
  $("advShowWindowDrag").checked = !a.DisableFullWindowDrag;
  $("advShowMenuAnims").checked = !a.DisableMenuAnims;
  $("advShowThemes").checked = !a.DisableThemes;
  $("advBitmapCachePersist").checked = a.BitmapCachePersist !== false;
  $("advAutoReconnect").checked = a.AutoReconnect !== false;
  $("advAuthLevel").value = String(Math.min(a.AuthLevel ?? 2, 2));
  $("advConnectionType").value = String(a.ConnectionType ?? 7);
  $("advUseWebAuth").checked = !!a.UseWebAuth;
  state.sort_mode = d.sort_mode;
}

function collectSettings() {
  return {
    resolution: $("setResolution").value.trim(),
    redirect_drive: !!$("setRedirectDrive").checked,
    local_drive_letter: $("setDriveLetter").value.trim() || "*",
    force_console: !!$("setConsole").checked,
    redirect_clipboard: !!$("setClipboard").checked,
    sort_mode: $("setSortMode").value || "manual",
    close_to_tray: !!$("setCloseToTray").checked,
    minimize_to_tray: !!$("setMinimizeToTray").checked,
    esc_to_tray: !!$("setEscToTray").checked,
    topmost: !!$("setTopmost").checked,
    auto_start: !!$("setAutoStart").checked,
    advanced: {
      IsPreset: false,
      UseMultiMon: !!$("advUseMultiMon").checked,
      ColorDepth: Number($("advColorDepth").value),
      ShowConnectionBar: !!$("advShowConnectionBar").checked,
      AudioMode: Number($("advAudioMode").value),
      KeyboardHook: Number($("advKeyboardHook").value),
      RedirectPrinters: !!$("advRedirectPrinters").checked,
      DisableWallpaper: !$("advShowWallpaper").checked,
      AllowFontSmoothing: !!$("advAllowFontSmoothing").checked,
      AllowDesktopComposition: !!$("advAllowDesktopComposition").checked,
      DisableFullWindowDrag: !$("advShowWindowDrag").checked,
      DisableMenuAnims: !$("advShowMenuAnims").checked,
      DisableThemes: !$("advShowThemes").checked,
      BitmapCachePersist: !!$("advBitmapCachePersist").checked,
      AutoReconnect: !!$("advAutoReconnect").checked,
      AuthLevel: Number($("advAuthLevel").value),
      ConnectionType: Number($("advConnectionType").value),
      UseWebAuth: !!$("advUseWebAuth").checked,
    },
  };
}

// ---------- 主密码 ----------

function renderMasterSection() {
  const cfg = !!state.master_configured;
  const unlocked = !!state.unlocked;
  $("masterOld").hidden = !cfg;
  $("masterOldLabel").hidden = !cfg;
  $("btnMasterRemove").hidden = !cfg;
  $("masterTag").textContent = !cfg ? "未配置" : unlocked ? "已解锁" : "未解锁";
  $("masterTag").setAttribute("variant", !cfg ? "neutral" : unlocked ? "success" : "warning");
  $("masterHint").textContent = !cfg
    ? "未配置：凭据以本机密钥加密（Windows DPAPI / Linux machine-id）。"
    : unlocked
      ? "已解锁：凭据以主密码派生密钥（M1$）加密，换机可带走。"
      : "未解锁：输入原主密码后才能修改或移除。";
}

async function saveMaster() {
  const nw = $("masterNew").value;
  const nw2 = $("masterNew2").value;
  const old = $("masterOld").value;
  if (state.master_configured && !state.unlocked && !old) { toast("请先输入原主密码"); return; }
  if (nw !== nw2) { toast("两次输入的新主密码不一致"); return; }
  if (!nw) { toast("请输入新主密码（移除请用右侧按钮）"); return; }
  try {
    const r = await api("POST", "/api/master/set", { new_pw: nw, old_pw: old });
    $("masterNew").value = ""; $("masterNew2").value = ""; $("masterOld").value = "";
    await loadState(); renderMasterSection();
    await loadConnections();
    toast(r.message || "主密码已保存");
  } catch (e) { toast("保存失败：" + e.message, 3200); }
}

async function removeMaster() {
  const old = $("masterOld").value;
  if (state.master_configured && !state.unlocked && !old) { toast("请先输入原主密码"); return; }
  if (!confirm("移除主密码后，凭据将改回本机密钥加密（不能跨机带走）。确定？")) return;
  try {
    const r = await api("POST", "/api/master/set", { new_pw: "", old_pw: old });
    $("masterNew").value = ""; $("masterNew2").value = ""; $("masterOld").value = "";
    await loadState(); renderMasterSection();
    await loadConnections();
    toast(r.message || "主密码已移除");
  } catch (e) { toast("移除失败：" + e.message, 3200); }
}

// ---------- 操作 ----------

function openNew() {
  editingId = null;
  $("dlgEdit").label = "新建连接";
  $("fHost").value = ""; $("fPort").value = "3389"; $("fUser").value = "Administrator";
  $("fPass").value = ""; $("fGroup").value = ""; $("fRemark").value = "";
  dlgShow("dlgEdit");
}

function openEdit(c) {
  editingId = c.id;
  $("dlgEdit").label = "编辑连接";
  $("fHost").value = c.host; $("fPort").value = String(c.port); $("fUser").value = c.user_name;
  $("fPass").value = ""; $("fGroup").value = c.group_name || ""; $("fRemark").value = c.remark || "";
  dlgShow("dlgEdit");
}

async function saveEdit() {
  const dto = {
    host: $("fHost").value.trim(),
    port: Number($("fPort").value) || 3389,
    user_name: $("fUser").value.trim(),
    secret: $("fPass").value,
    group_name: $("fGroup").value.trim(),
    remark: $("fRemark").value,
  };
  if (!dto.host) { toast("主机不能为空"); return; }
  try {
    if (editingId == null) await api("POST", "/api/connections", dto);
    else await api("PUT", `/api/connections/${editingId}`, dto);
    dlgHide("dlgEdit");
    await loadConnections(); await loadState();
    toast("已保存");
  } catch (e) { toast("保存失败：" + e.message, 3200); }
}

async function deleteConn(id) {
  if (!confirm("删除这条连接记录？此操作不可恢复。")) return;
  try { await api("DELETE", `/api/connections/${id}`); await loadConnections(); await loadState(); toast("已删除"); }
  catch (e) { toast("删除失败：" + e.message); }
}

async function connectConn(id) {
  const btn = document.querySelector(`tr[data-id="${id}"] [data-act="connect"]`);
  if (btn) btn.loading = true;
  try { await api("POST", `/api/connections/${id}/connect`); toast("已发起连接"); }
  catch (e) { toast("连接失败：" + e.message, 3600); }
  finally { if (btn) btn.loading = false; }
}

async function repairCred(id) {
  const c = connections.find((x) => x.id === id);
  if (!c) return;
  try {
    const r = await api("POST", "/api/credentials/repair", { host: c.host });
    toast(r.message || "已清理旧凭证");
  } catch (e) { toast("修复凭证失败：" + e.message, 3200); }
}

async function batchConnect() {
  const ids = [...document.querySelectorAll("#rows tr[data-id].sel")].map((tr) => Number(tr.dataset.id));
  if (!ids.length) { toast("请先勾选要连接的记录"); return; }
  try {
    const r = await api("POST", "/api/connections/batch-connect", { ids });
    const fail = r.results.filter((x) => !x.ok).length;
    toast(`批量连接完成：成功 ${r.ok_count} / 失败 ${fail}`, 3200);
    await loadConnections(); await loadState();
  } catch (e) { toast("批量连接失败：" + e.message, 3200); }
}

async function exportRdp(id) {
  try {
    const res = await fetch(`/api/connections/${id}/rdp`, { headers: { "X-Shulian-Token": TOKEN } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const c = connections.find((x) => x.id === id);
    const blob = new Blob([text], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${(c && c.host) || "connection"}.rdp`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch (e) { toast("导出失败：" + e.message); }
}

async function exportBackup() {
  try {
    const res = await fetch("/api/backup/export", { headers: { "X-Shulian-Token": TOKEN } });
    if (res.status === 423) { showGate(); throw new Error("launch_locked"); }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `shulian-backup-${Date.now()}.db`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast("备份已导出");
  } catch (e) { toast("导出失败：" + (e.message === "launch_locked" ? "请先解锁启动密码" : e.message), 3600); }
}

async function importBackup(file) {
  if (!file) return;
  if (!confirm("导入将覆盖当前全部连接与设置（自动留 data.db.bak）。继续？")) return;
  try {
    const buf = await file.arrayBuffer();
    const res = await fetch("/api/backup/import", {
      method: "POST",
      headers: { "X-Shulian-Token": TOKEN, "Content-Type": "application/octet-stream" },
      body: buf,
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (res.status === 423) { showGate(); toast("请先解锁启动密码再导入", 3200); return; }
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    toast(data.message || "已导入", 3200);
    // 导入后会话态全变：重新取 state 决定是否弹门禁；再刷新列表/设置
    await loadState();
    renderLaunchSection();
    renderMasterSection();
    if (!state.launch_unlocked) { showGate(); return; }
    await loadSettings();
    await loadConnections();
  } catch (e) { toast("导入失败：" + e.message, 4200); }
}

async function scan() {
  $("scanInfo").textContent = "扫描中…";
  try {
    const results = await api("POST", "/api/probe", {});
    const map = new Map(results.map((r) => [r.id, r.online]));
    connections.forEach((c) => { c._status = map.has(c.id) ? (map.get(c.id) ? "online" : "offline") : c._status; });
    const on = results.filter((r) => r.online).length;
    $("scanInfo").textContent = `${on}/${results.length} 在线`;
    renderRows();
  } catch (e) { $("scanInfo").textContent = "扫描失败"; toast("扫描失败：" + e.message); }
}

async function unlock() {
  const pw = $("mPass").value;
  if (!pw) { toast("请输入主密码"); return; }
  try {
    await api("POST", "/api/session/unlock", { pw });
    dlgHide("dlgUnlock"); $("mPass").value = "";
    await loadState(); renderMasterSection(); await loadConnections(); toast("已解锁");
  } catch (e) { toast("解锁失败：" + e.message, 3000); }
}

async function lock() {
  try { await api("POST", "/api/session/lock"); await loadState(); renderMasterSection(); await loadConnections(); toast("已锁定"); }
  catch (e) { toast("锁定失败：" + e.message); }
}

// ---------- 启动密码门禁 ----------

function showGate() {
  const dlg = $("dlgLaunchGate");
  if (dlg.open) return;
  $("gateSecret").value = "";
  $("launchGateHint").textContent = state.launch_locked_seconds > 0
    ? `启动密码已锁定，请 ${state.launch_locked_seconds} 秒后重试`
    : "本工具已设置启动密码，输入后才能查看连接列表。";
  dlgShow("dlgLaunchGate");
}

async function submitGate() {
  const secret = $("gateSecret").value;
  if (!secret) { toast("请输入启动密码"); return; }
  try {
    await api("POST", "/api/launch/unlock", { secret });
    dlgHide("dlgLaunchGate");
    $("gateSecret").value = "";
    await loadState();
    await loadSettings();
    await loadConnections();
    toast("已解锁");
  } catch (e) {
    if (e.message !== "launch_locked") toast(e.message, 3200);
  }
}

/** 更新设置页启动密码区域。 */
function renderLaunchSection() {
  const cfg = !!state.launch_configured;
  $("launchOld").hidden = !cfg;
  $("launchOldLabel").hidden = !cfg;
  $("btnLaunchRemove").hidden = !cfg;
  $("launchHint").textContent = cfg
    ? "已设置：下次打开需先输入启动密码；连续输错 5 次锁定（随次数递增，上限 60 分钟）。"
    : "未设置：任何人打开本工具都能看到连接列表。";
}

async function saveLaunchSecret() {
  const newSecret = $("launchNew").value;
  const oldSecret = $("launchOld").value;
  if (!newSecret) { toast("请输入新启动密码"); return; }
  try {
    const r = await api("POST", "/api/launch/set", { new_secret: newSecret, old_secret: oldSecret, remove: false });
    $("launchNew").value = ""; $("launchOld").value = "";
    await loadState();
    renderLaunchSection();
    toast(r.message || "已保存启动密码");
  } catch (e) {
    if (e.message !== "launch_locked") toast("保存失败：" + e.message, 3200);
  }
}

async function removeLaunchSecret() {
  const oldSecret = $("launchOld").value;
  if (!oldSecret) { toast("请输入当前启动密码"); return; }
  if (!confirm("移除后打开本工具将不再询问启动密码，确定？")) return;
  try {
    const r = await api("POST", "/api/launch/set", { new_secret: "", old_secret: oldSecret, remove: true });
    $("launchOld").value = "";
    await loadState();
    renderLaunchSection();
    toast(r.message || "已移除启动密码");
  } catch (e) {
    if (e.message !== "launch_locked") toast("移除失败：" + e.message, 3200);
  }
}

// ---------- 本机远程桌面服务 ----------

async function loadLocalRdp() {
  try {
    const s = await api("GET", "/api/local-rdp/status");
    $("srvEnabled").checked = !!s.enabled;
    $("srvEnabledText").textContent = s.enabled ? "允许远程连接" : "已禁止远程连接";
    $("srvPort").value = String(s.port);
    $("srvListen").textContent = s.listening ? `端口 ${s.port} 正在监听` : `端口 ${s.port} 未监听`;
    $("srvElevTag").textContent = s.elevated ? "管理员" : "普通权限";
    if (s.elevated) $("srvElevTag").setAttribute("variant", "success");
    else $("srvElevTag").setAttribute("variant", "neutral");
    // 平台相关文案：Windows（注册表/UAC/helper）vs Linux（xrdp.ini/systemd/ufw）
    const isWin = s.platform !== "linux";
    $("srvElevHint").textContent = isWin
      ? "修改开关/端口时由独立提权 helper 执行（会弹一次 UAC）"
      : "修改开关/端口需 root 权限（xrdp 服务由 systemd 管理）";
    $("srvHint").textContent = isWin
      ? "只读状态不需要管理员权限；改端口按「先放行新端口 → 再改注册表 → 最后删旧规则」执行，任一步失败自动回滚。"
      : "只读状态不需要 root；改端口按「ufw 先放行新端口 → 改 /etc/xrdp/xrdp.ini → 重启 xrdp 服务 → 删旧端口规则」执行，任一步失败自动回滚。";
  } catch (e) {
    if (e.message !== "launch_locked") $("srvHint").textContent = "读取失败：" + e.message;
  }
}

async function setLocalRdpEnabled(enabled) {
  try {
    await api("POST", "/api/local-rdp/enabled", { enabled });
    toast(enabled ? "已启用远程桌面" : "已禁用远程桌面");
  } catch (e) {
    if (e.message !== "launch_locked") toast("操作失败：" + e.message, 3600);
  }
  // 启停服务后等状态收敛（最多 ~8s）
  await waitLocalRdp(Number($("srvPort").value), enabled);
}

async function waitLocalRdp(port, wantListening, timeoutMs = 8000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    await loadLocalRdp();
    const cur = Number($("srvPort").value);
    const listening = $("srvListen").textContent.includes("正在监听");
    if (cur === port && listening === wantListening) return true;
    await new Promise((r) => setTimeout(r, 400));
  }
  await loadLocalRdp();
  return false;
}

async function setLocalRdpPort() {
  const port = Number($("srvPort").value);
  if (!port || port < 1 || port > 65535) { toast("端口范围必须在 1 到 65535 之间"); return; }
  let failed = false;
  try {
    await api("POST", "/api/local-rdp/port", { port });
    toast(`端口已改为 ${port}`);
  } catch (e) {
    failed = true;
    if (e.message !== "launch_locked") toastErr("改端口失败：" + e.message, 4000);
  }
  // xrdp restart / 服务切换有 1~2s 延迟：等到监听状态与端口一致再落定
  const ok = await waitLocalRdp(port, true);
  if (!ok && !failed) toastErr(`端口已写入，但 ${port} 尚未监听（服务可能还在重启）`, 3200);
}

// ---------- 事件绑定 ----------

async function openGroup(group) {
  currentGroup = group;
  $("gName").value = group;
  $("gResolution").value = ""; $("gCbEnable").checked = false; $("gCb").checked = false;
  try {
    const o = await api("GET", `/api/groups/${encodeURIComponent(group)}`);
    if (o) {
      $("gResolution").value = o.resolution || "";
      if (o.redirect_clipboard !== null && o.redirect_clipboard !== undefined) {
        $("gCbEnable").checked = true; $("gCb").checked = !!o.redirect_clipboard;
      }
    }
  } catch { /* 无覆盖 */ }
  dlgShow("dlgGroup");
}

async function saveGroup() {
  const o = {};
  const res = $("gResolution").value.trim();
  if (res) o.resolution = res;
  if ($("gCbEnable").checked) o.redirect_clipboard = $("gCb").checked;
  try {
    await api("PUT", `/api/groups/${encodeURIComponent(currentGroup)}`, o);
    dlgHide("dlgGroup"); toast("分组设置已保存");
  } catch (e) { toast("保存失败：" + e.message); }
}

function bindEvents() {
  // 导航
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.removeAttribute("aria-current"));
      btn.setAttribute("aria-current", "page");
      const page = btn.dataset.page;
      for (const p of ["connections", "settings", "server"]) $(`page-${p}`).hidden = p !== page;
      $("pageTitle").textContent = { connections: "连接管理", settings: "设置", server: "本机远程桌面" }[page];
      $("btnNew").hidden = page !== "connections";
      $("btnScan").hidden = page !== "connections";
      $("btnBatchConnect").hidden = page !== "connections";
      if (page === "settings") { loadSettings().then(() => { renderLaunchSection(); renderMasterSection(); }); }
      if (page === "server") loadLocalRdp();
    });
  });

  // 设置页页签
  document.querySelectorAll("#setTabs .tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      document.querySelectorAll("#setTabs .tab-btn").forEach((b) => {
        const on = b === btn;
        b.setAttribute("variant", on ? "primary" : "default");
      });
      document.querySelectorAll(".set-pane").forEach((pane) => { pane.hidden = pane.dataset.pane !== tab; });
    });
  });
  $("setResolutionPreset").addEventListener("sl-change", (e) => {
    const v = e.target.value || "";
    if (v) $("setResolution").value = v === "全屏" ? "" : v;
  });
  $("btnMasterSave").addEventListener("click", saveMaster);
  $("btnMasterRemove").addEventListener("click", removeMaster);
  $("btnBatchConnect").addEventListener("click", batchConnect);
  $("btnBackupExport").addEventListener("click", exportBackup);
  $("btnBackupImport").addEventListener("click", () => $("backupFile").click());
  $("backupFile").addEventListener("change", async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    await importBackup(f);
    ev.target.value = ""; // 允许重复选同一个文件
  });
  $("rows").addEventListener("change", (ev) => {
    if (ev.target.classList.contains("row-pick")) {
      const tr = ev.target.closest("tr[data-id]");
      if (tr) tr.classList.toggle("sel", ev.target.checked);
    }
  });
  $("btnNew").addEventListener("click", openNew);
  $("btnSave").addEventListener("click", saveEdit);
  $("btnCancel").addEventListener("click", () => dlgHide("dlgEdit"));
  $("btnScan").addEventListener("click", scan);
  $("btnUnlock").addEventListener("click", () => dlgShow("dlgUnlock"));
  $("btnGateOk").addEventListener("click", submitGate);
  $("gateSecret").addEventListener("keydown", (e) => { if (e.key === "Enter") submitGate(); });
  $("btnLaunchSave").addEventListener("click", saveLaunchSecret);
  $("btnLaunchRemove").addEventListener("click", removeLaunchSecret);
  $("srvEnabled").addEventListener("sl-change", (e) => setLocalRdpEnabled(!!e.target.checked));
  $("btnSrvPort").addEventListener("click", setLocalRdpPort);
  $("btnSrvRefresh").addEventListener("click", loadLocalRdp);
  $("btnLock").addEventListener("click", lock);
  $("btnUnlockOk").addEventListener("click", unlock);
  $("btnUnlockCancel").addEventListener("click", () => dlgHide("dlgUnlock"));
  $("btnGroupSave").addEventListener("click", saveGroup);
  $("btnGroupCancel").addEventListener("click", () => dlgHide("dlgGroup"));
  $("btnSaveSettings").addEventListener("click", async () => {
    try {
      await api("PUT", "/api/settings", collectSettings());
      await loadSettings(); toast("设置已保存");
    } catch (e) { toast("保存失败：" + e.message, 3200); }
  });

  $("filter").addEventListener("input", renderRows);
  $("groupFilter").addEventListener("sl-change", renderRows);

  // 表格内的按钮（事件委托）
  $("rows").addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr[data-id]");
    if (!tr) return;
    const id = Number(tr.dataset.id);
    const c = connections.find((x) => x.id === id);
    const actEl = ev.target.closest("[data-act]");
    if (!actEl) return;
    switch (actEl.dataset.act) {
      case "connect": connectConn(id); break;
      case "edit": openEdit(c); break;
      case "rdp": exportRdp(id); break;
      case "repair": repairCred(id); break;
      case "delete": deleteConn(id); break;
      case "group": if (c && c.group_name) openGroup(c.group_name); else toast("该连接未分组"); break;
    }
  });
}

// ---------- 启动 ----------

(async function main() {
  await waitComponents();
  bindEvents();
  if (!TOKEN) {
    document.body.innerHTML = `<div style="padding:40px;font-family:sans-serif;color:#b91c1c">
      缺少会话令牌：请通过启动输出里的 SHULIAN_URL 打开（形如 http://127.0.0.1:端口/#token=...）</div>`;
    return;
  }
  try {
    await loadState();
    renderLaunchSection();
    renderMasterSection();
    if (!state.launch_unlocked) {
      // 门禁关闭：弹启动密码框，不加载业务数据（业务接口也会 423）
      showGate();
      return;
    }
    await loadSettings();
    await loadConnections();
  } catch (e) {
    toast("初始化失败：" + e.message, 4000);
  }
})();
