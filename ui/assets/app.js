/* Tolink 前端：原生 JS + Shoelace Web Components（无构建链）。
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
/** 勾选的连接 id 集合：跨筛选/刷新保留，删除记录时自动清理 */
const selectedIds = new Set();
/** 已知分组覆盖（组名数组），并入筛选下拉 */
let overrideGroups = [];
/** 启动门禁倒计时定时器 */
let gateTimer = null;

const $ = (id) => document.getElementById(id);

/** 等待 Shoelace 组件注册完成（模块脚本延迟执行，app.js 是同步脚本先跑）。 */
async function waitComponents(timeoutMs = 3000) {
  if (customElements.get("sl-dialog")) return;
  await Promise.race([
    customElements.whenDefined("sl-dialog"),
    new Promise((resolve) => setTimeout(resolve, timeoutMs)),
  ]);
}

/** 对话框显示/隐藏：组件已升级用自带的 show()/hide()，未升级时退回 open 属性兜底。 */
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
/** 防重复提交：按钮 loading 期间拦截键盘/脚本重复触发，避免慢操作（如 PBKDF2 200k）请求堆积。 */
function tryEnter(fn, lockKey) {
  const key = lockKey || fn.name || "fn";
  tryEnter._flags = tryEnter._flags || {};
  if (tryEnter._flags[key]) return false;
  tryEnter._flags[key] = true;
  return true;
}
function exitEnter(lockKey) {
  tryEnter._flags = tryEnter._flags || {};
  delete tryEnter._flags[lockKey];
}

function isDlgOpen(sel) {
  const dlg = $(sel);
  return !!(dlg && dlg.hasAttribute("open"));
}

/** 统一 API 调用：
 *  - 423 + code=launch_locked → 弹门禁并抛错（err.data.code === "launch_locked"）
 *  - 423 + code=locked（解锁接口返回的「锁定期中」）→ 不弹新门禁、不重置输入，把错误体原样抛出供调用方处理倒计时
 *  - 409 / 业务 code=master_locked → 标记 master_locked 供调用方提示解锁主密码
 */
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
  if (!res.ok) {
    const isLaunchLocked = res.status === 423 && (data && data.code === "launch_locked");
    if (isLaunchLocked) {
      try { await loadState(); } catch (_) {}
      showGate();
    }
    const msg = (data && data.error) ? data.error : `HTTP ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    err.data = data;
    err.code = (data && data.code) || (isLaunchLocked ? "launch_locked" : "");
    throw err;
  }
  return data;
}

function toast(msg, ms = 2200) {
  const t = $("toast");
  t.textContent = msg;
  t.style.display = "block";
  t.style.background = "#0b1a2e";
  toast._err = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.style.display = "none"; }, ms);
}
function toastErr(msg, ms = 3400) {
  toast(msg, ms);
  toast._err = true;
  $("toast").style.background = "#b91c1c";
}

/** 统一错误提示：识别门禁/主密码未解锁专用 code。 */
function reportError(prefix, e) {
  if (e && e.code === "launch_locked") { showGate(); return; }
  if (e && e.code === "master_locked") {
    toastErr(`${prefix}：主密码未解锁，请先点右上角「解锁」`, 3600);
    if (state.master_configured && !state.unlocked) dlgShow("dlgUnlock");
    return;
  }
  toastErr(`${prefix}：${(e && e.message) || e}`, 3600);
}

function relTime(unixSec) {
  if (!unixSec) return "从未";
  const diff = Date.now() / 1000 - unixSec;
  if (diff < 0) return "刚刚";
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)} 天前`;
  const d = new Date(unixSec * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// ---------- 列表渲染 ----------
function visibleConnections() {
  const q = ($("filter").value || "").trim().toLowerCase();
  const g = $("groupFilter").value || "";
  const gLower = g.toLowerCase();
  return connections.filter((c) => {
    const hitQ = !q || [c.host, c.user_name, c.remark, c.group_name].some((v) => (v || "").toLowerCase().includes(q));
    const hitG = !g || (c.group_name || "").toLowerCase() === gLower;
    return hitQ && hitG;
  });
}

function renderRows() {
  // 清理已删除连接的勾选
  const liveIds = new Set(connections.map((c) => c.id));
  for (const id of [...selectedIds]) { if (!liveIds.has(id)) selectedIds.delete(id); }

  const list = visibleConnections();
  const body = $("rows");
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="10" class="empty">${connections.length ? "无匹配记录" : "暂无连接记录"}</td></tr>`;
  } else {
    body.innerHTML = list.map((c) => {
      const checked = selectedIds.has(c.id) ? "checked" : "";
      const selClass = selectedIds.has(c.id) ? "sel" : "";
      return `
    <tr data-id="${c.id}" class="${selClass}">
      <td class="pick"><input type="checkbox" class="row-pick" data-pick="${c.id}" ${checked} title="勾选后批量连接"></td>
      <td class="drag-handle" title="拖动排序">⋮⋮</td>
      <td><span class="dot ${c._status || "unknown"}"></span>${c._status === "online" ? "在线" : c._status === "offline" ? "离线" : "未测"}</td>
      <td class="host" title="${esc(c.host)}">${esc(c.host)}</td>
      <td>${c.port}</td>
      <td>${esc(c.user_name)}</td>
      <td class="col-group">${c.group_name ? `<sl-tag size="small">${esc(c.group_name)}</sl-tag>` : ""}</td>
      <td class="remark" title="${esc(c.remark)}">${esc(c.remark)}</td>
      <td class="col-last">${relTime(c.last_connected_at)}</td>
      <td>
        <sl-button size="small" variant="primary" data-act="connect">连接</sl-button>
        <sl-dropdown data-act="more">
          <sl-icon-button slot="trigger" size="small" name="three-dots-vertical" label="更多"></sl-icon-button>
          <sl-menu>
            <sl-menu-item data-act="edit">编辑</sl-menu-item>
            <sl-menu-item data-act="group">组覆盖设置…</sl-menu-item>
            <sl-menu-item data-act="rdp">导出 .rdp</sl-menu-item>
            <sl-menu-item data-act="repair">修复凭证</sl-menu-item>
            <sl-menu-item data-act="delete">删除</sl-menu-item>
          </sl-menu>
        </sl-dropdown>
      </td>
    </tr>`;
    }).join("");
  }
  updatePickAll(list);

  // 仅在手工排序模式且未筛选（可见 = 全部）时允许拖拽，避免部分列表重排顺序歧义
  if (sortable) { sortable.destroy(); sortable = null; }
  const isFiltering = !!(($("filter").value || "").trim() || $("groupFilter").value);
  if (state.sort_mode !== "recent" && !isFiltering) {
    sortable = Sortable.create(body, {
      handle: ".drag-handle", animation: 150, ghostClass: "sortable-ghost",
      onEnd: async (evt) => {
        const ids = [...body.querySelectorAll("tr[data-id]")].map((tr) => Number(tr.dataset.id));
        // 拖拽后的顺序更新到本地 connections，服务端保存失败时回滚界面顺序
        const prev = connections.slice();
        const byId = new Map(connections.map((c) => [c.id, c]));
        connections = ids.map((id) => byId.get(id)).filter(Boolean);
        try {
          await api("POST", "/api/connections/reorder", { ids });
          await loadConnections();
          toast("排序已保存");
        } catch (e) {
          connections = prev;
          renderRows();
          reportError("排序失败", e);
        }
        void evt;
      },
    });
  }
}

function updatePickAll(visibleList) {
  const pa = $("pickAll");
  if (!pa) return;
  const n = visibleList.filter((c) => selectedIds.has(c.id)).length;
  pa.checked = visibleList.length > 0 && n === visibleList.length;
  pa.indeterminate = n > 0 && n < visibleList.length;
  $("selInfo").textContent = selectedIds.size ? `已选 ${selectedIds.size} 条` : "";
  $("btnBatchConnect").textContent = selectedIds.size ? `批量连接(${selectedIds.size})` : "批量连接";
}

function renderGroups() {
  const groups = [...new Set([
    ...connections.map((c) => c.group_name).filter(Boolean),
    ...overrideGroups,
  ])].sort((a, b) => a.localeCompare(b, "zh-CN"));
  const sel = $("groupFilter");
  const cur = sel.value || "";
  sel.innerHTML = `<sl-option value="">全部分组</sl-option>` +
    groups.map((g) => `<sl-option value="${esc(g)}">${esc(g)}</sl-option>`).join("");
  // 若之前选中的分组因覆盖清除+连接删除而不存在了，回落「全部分组」
  if (groups.includes(cur) || cur === "") sel.value = cur;
  else sel.value = "";
}

function renderTopbar() {
  $("ver").textContent = "v" + (state.version || "0.1.0");
  $("pageMeta").textContent = `${state.count} 条记录`;
  $("btnUnlock").hidden = !state.master_configured || state.unlocked;
  $("btnLock").hidden = !state.unlocked && !state.launch_unlocked;
  $("lockState").textContent = !state.master_configured
    ? "主密码：未设置"
    : state.unlocked ? "主密码：已解锁" : "主密码：未解锁";
}

// ---------- 数据加载 ----------
async function loadState() {
  state = await api("GET", "/api/state");
  renderTopbar();
  renderMasterSection();
  renderLaunchSection();
}

async function loadConnections() {
  connections = await api("GET", "/api/connections");
  renderGroups();
  renderRows();
}

async function loadOverrideGroups() {
  try { overrideGroups = (await api("GET", "/api/groups")) || []; } catch { overrideGroups = []; }
}

// ---------- 设置 ----------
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
  $("setVerifyCert").checked = !!d.verify_server_cert;
  $("setSortMode").value = d.sort_mode || "manual";
  $("setCloseToTray").checked = d.close_to_tray !== false;
  $("setMinimizeToTray").checked = d.minimize_to_tray !== false;
  $("setEscToTray").checked = !!d.esc_to_tray;
  $("setTopmost").checked = !!d.topmost;
  $("setAutoStart").checked = !!d.auto_start;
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
  $("advAuthLevel").value = String(Math.min(Math.max(a.AuthLevel ?? 2, 0), 2));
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
    verify_server_cert: !!$("setVerifyCert").checked,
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
  $("masterTag").textContent = !cfg ? "未设置" : unlocked ? "已解锁" : "未解锁";
  $("masterTag").setAttribute("variant", !cfg ? "neutral" : unlocked ? "success" : "warning");
  $("masterHint").textContent = !cfg
    ? "未设置：连接密码以本机密钥加密，只能在当前电脑、当前用户下解密。"
    : unlocked
      ? "已解锁：连接密码以主密码加密，备份带到其他电脑后输入同一主密码即可继续使用。"
      : "未解锁：已加密的连接密码暂不可用；请点右上角「解锁」，或输入原主密码后修改、移除。";
}

async function saveMaster() {
  if (!tryEnter(null, "saveMaster")) return;
  try {
    const nw = $("masterNew").value;
    const nw2 = $("masterNew2").value;
    const old = $("masterOld").value;
    if (state.master_configured && !state.unlocked && !old) { toast("请先输入原主密码"); return; }
    if (!nw) { toast("请输入新主密码（移除请点下方「移除主密码」）"); return; }
    if (nw !== nw2) { toast("两次输入的新主密码不一致"); return; }
    try {
      const r = await api("POST", "/api/master/set", { new_pw: nw, old_pw: old });
      $("masterNew").value = ""; $("masterNew2").value = ""; $("masterOld").value = "";
      await loadState();
      await loadConnections();
      toast(r.message || "主密码已保存");
    } catch (e) { reportError("保存失败", e); }
  } finally { exitEnter("saveMaster"); }
}

async function removeMaster() {
  const old = $("masterOld").value;
  if (state.master_configured && !state.unlocked && !old) { toast("请先输入原主密码"); return; }
  if (!confirm("移除主密码后，连接密码将改回本机密钥加密，备份带到其他电脑将无法解密。确定移除？")) return;
  try {
    const r = await api("POST", "/api/master/set", { new_pw: "", old_pw: old });
    $("masterNew").value = ""; $("masterNew2").value = ""; $("masterOld").value = "";
    await loadState();
    await loadConnections();
    toast(r.message || "主密码已移除");
  } catch (e) { reportError("移除失败", e); }
}

async function unlock() {
  if (!tryEnter(null, "unlock")) return;
  try {
    const pw = $("mPass").value;
    if (!pw) { toast("请输入主密码"); return; }
    try {
      await api("POST", "/api/session/unlock", { pw });
      dlgHide("dlgUnlock"); $("mPass").value = "";
      await loadState(); await loadConnections(); toast("已解锁");
    } catch (e) { reportError("解锁失败", e); }
  } finally { exitEnter("unlock"); }
}

async function lock() {
  try {
    await api("POST", "/api/session/lock");
    connections = []; // 门禁重新关闭时不保留列表明文到 DOM
    renderRows();
    await loadState();
    if (!state.launch_unlocked) {
      showGate();
      toast("已锁定（含启动密码门禁）");
    } else {
      await loadConnections();
      toast("已锁定主密码");
    }
  } catch (e) { reportError("锁定失败", e); }
}

// ---------- 连接 CRUD / 操作 ----------
// 新建/编辑表单常驻在连接页左侧卡片（#connFormCard），不再使用对话框。
// focusForm()：把焦点送到主机输入框；窄屏（表单在列表上方）时顺带滚到表单。
function focusForm() {
  requestAnimationFrame(() => {
    const card = $("connFormCard");
    if (card && card.getBoundingClientRect().top < 0) card.scrollIntoView({ behavior: "smooth", block: "start" });
    const host = $("fHost");
    if (host && typeof host.focus === "function") host.focus();
  });
}
function openNew() {
  editingId = null;
  $("connFormTitle").textContent = "新建连接";
  $("fHost").value = ""; $("fPort").value = "3389"; $("fUser").value = "Administrator";
  $("fPass").value = ""; $("fGroup").value = ""; $("fRemark").value = "";
  $("btnCancel").textContent = "清空";
  focusForm();
}

function openEdit(c) {
  if (!c) return;
  editingId = c.id;
  $("connFormTitle").textContent = "编辑连接";
  $("fHost").value = c.host; $("fPort").value = String(c.port); $("fUser").value = c.user_name;
  $("fPass").value = ""; $("fGroup").value = c.group_name || ""; $("fRemark").value = c.remark || "";
  $("btnCancel").textContent = "取消编辑";
  focusForm();
}

async function saveEdit() {
  if (!tryEnter(null, "saveEdit")) return;
  try {
    const host = $("fHost").value.trim();
    const portRaw = String($("fPort").value).trim();
    const port = portRaw === "" ? 3389 : Number(portRaw);
    if (!host) { toast("主机不能为空"); return; }
    if (!Number.isInteger(port) || port < 1 || port > 65535) { toast("端口范围必须在 1 到 65535 之间"); return; }
    const dto = {
      host,
      port,
      user_name: $("fUser").value.trim(),
      secret: $("fPass").value,
      group_name: $("fGroup").value.trim(),
      remark: $("fRemark").value,
    };
    try {
      if (editingId == null) await api("POST", "/api/connections", dto);
      else await api("PUT", `/api/connections/${editingId}`, dto);
      await loadConnections(); await loadState();
      // 保存后回到「新建」状态：表单常驻，不能像对话框那样一关了之
      editingId = null;
      $("connFormTitle").textContent = "新建连接";
      $("fHost").value = ""; $("fPort").value = "3389"; $("fUser").value = "Administrator";
      $("fPass").value = ""; $("fGroup").value = ""; $("fRemark").value = "";
      $("btnCancel").textContent = "清空";
      toast("已保存");
    } catch (e) { reportError("保存失败", e); }
  } finally { exitEnter("saveEdit"); }
}

async function deleteConn(id) {
  if (!confirm("删除这条连接记录？此操作不可恢复。")) return;
  try {
    await api("DELETE", `/api/connections/${id}`);
    selectedIds.delete(id);
    await loadConnections(); await loadState(); toast("已删除");
  } catch (e) { reportError("删除失败", e); }
}

async function connectConn(id) {
  const btn = document.querySelector(`tr[data-id="${id}"] [data-act="connect"]`);
  if (btn) btn.loading = true;
  try {
    await api("POST", `/api/connections/${id}/connect`);
    toast("已发起连接");
    await loadConnections();
    // loadConnections 重建了行节点，恢复对应按钮 loading 状态清理
  } catch (e) {
    reportError("连接失败", e);
  } finally {
    const b2 = document.querySelector(`tr[data-id="${id}"] [data-act="connect"]`);
    if (b2) b2.loading = false;
    void btn;
  }
}

async function repairCred(id) {
  const c = connections.find((x) => x.id === id);
  if (!c) return;
  try {
    const r = await api("POST", "/api/credentials/repair", { host: c.host });
    if (r.ok === false) toast(r.message || "未发现旧凭证");
    else toast(r.message || "已清理旧凭证");
  } catch (e) { reportError("修复凭证失败", e); }
}

async function batchConnect() {
  const ids = [...selectedIds];
  if (!ids.length) { toast("请先勾选要连接的记录"); return; }
  const btn = $("btnBatchConnect");
  btn.loading = true;
  try {
    const r = await api("POST", "/api/connections/batch-connect", { ids });
    const fail = r.results.filter((x) => !x.ok).length;
    const masterLocked = r.results.some((x) => !x.ok && x.code === "master_locked");
    if (fail === 0) toast(`批量连接完成：成功 ${r.ok_count} 条`, 3200);
    else toastErr(`批量连接完成：成功 ${r.ok_count} / 失败 ${fail}`, 3600);
    if (masterLocked && state.master_configured && !state.unlocked) {
      dlgShow("dlgUnlock");
    }
    await loadConnections(); await loadState();
  } catch (e) { reportError("批量连接失败", e); }
  finally { btn.loading = false; }
}

function triggerDownload(blob, filename) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

/** .rdp 文本编码为 UTF-16LE(BOM)：与 mstsc 原生保存格式一致，双击直接打开时中文用户名不乱码。 */
function encodeUtf16Le(text) {
  const arr = new Uint8Array(2 + text.length * 2);
  arr[0] = 0xFF; arr[1] = 0xFE;
  for (let i = 0; i < text.length; i++) {
    const u = text.charCodeAt(i);
    arr[2 + i * 2] = u & 0xFF;
    arr[3 + i * 2] = u >> 8;
  }
  return new Uint8Array(arr);
}

async function exportRdp(id) {
  try {
    const res = await fetch(`/api/connections/${id}/rdp`, { headers: { "X-Shulian-Token": TOKEN } });
    if (res.status === 423) { showGate(); return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const c = connections.find((x) => x.id === id);
    const safeHost = ((c && c.host) || "connection").replace(/[\\/:*?"<>|]/g, "_");
    const port = (c && c.port) || 3389;
    triggerDownload(new Blob([encodeUtf16Le(text)], { type: "application/x-rdp" }), `${safeHost}_${port}.rdp`);
    toast("已导出 .rdp（不含密码）");
  } catch (e) { reportError("导出失败", e); }
}

async function exportBackup() {
  try {
    const res = await fetch("/api/backup/export", { headers: { "X-Shulian-Token": TOKEN } });
    if (res.status === 423) { showGate(); return; }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { msg = (await res.json()).error || msg; } catch (_) {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    // 文件名优先取服务端 Content-Disposition
    const cd = res.headers.get("content-disposition") || "";
    const m = cd.match(/filename="([^"]+)"/);
    const fname = m ? m[1] : `shulian-backup-${Date.now()}.db`;
    triggerDownload(blob, fname);
    toast("备份已导出");
  } catch (e) { reportError("导出失败", e); }
}

async function importBackup(file) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) { toastErr("备份文件超过 32MB 上限"); return; }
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
    selectedIds.clear();
    connections = [];
    renderRows();
    await loadState();
    if (!state.launch_unlocked) { showGate(); return; }
    await loadSettings();
    await loadOverrideGroups();
    await loadConnections();
  } catch (e) { toastErr("导入失败：" + e.message, 4200); }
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
  } catch (e) { $("scanInfo").textContent = "扫描失败"; reportError("扫描失败", e); }
}

// ---------- 启动密码门禁 ----------
function showGate() {
  const dlg = $("dlgLaunchGate");
  refreshGateHint().then(() => {
    if (!isDlgOpen("dlgLaunchGate")) dlgShow("dlgLaunchGate");
  });
  void dlg;
}

async function refreshGateHint() {
  try {
    state = await api("GET", "/api/state");
    renderTopbar();
  } catch (_) {}
  const secs = Number(state.launch_locked_seconds || 0);
  if (secs > 0) startGateCountdown(secs);
  else {
    stopGateCountdown();
    $("launchGateHint").textContent = "本工具已设置启动密码，输入后才能查看连接列表。";
    $("btnGateOk").disabled = false;
  }
}

function stopGateCountdown() {
  if (gateTimer) { clearInterval(gateTimer); gateTimer = null; }
}

function startGateCountdown(seconds) {
  stopGateCountdown();
  let left = Math.max(1, Math.ceil(seconds));
  const render = () => {
    if (left <= 0) {
      stopGateCountdown();
      $("btnGateOk").disabled = false;
      $("launchGateHint").textContent = "本工具已设置启动密码，输入后才能查看连接列表。";
      return;
    }
    const m = Math.floor(left / 60);
    const s = left % 60;
    $("launchGateHint").textContent = m > 0
      ? `启动密码已锁定，请在 ${m} 分 ${s} 秒后重试`
      : `启动密码已锁定，请在 ${s} 秒后重试`;
    left -= 1;
  };
  render();
  $("btnGateOk").disabled = true;
  gateTimer = setInterval(render, 1000);
}

async function submitGate() {
  const secret = $("gateSecret").value;
  if (!secret) { toast("请输入启动密码"); return; }
  if (!tryEnter(null, "submitGate")) return;
  const btn = $("btnGateOk");
  btn.loading = true;
  try {
    await api("POST", "/api/launch/unlock", { secret });
    stopGateCountdown();
    dlgHide("dlgLaunchGate");
    $("gateSecret").value = "";
    await loadState();
    await loadSettings();
    await loadOverrideGroups();
    await loadConnections();
    toast("已解锁");
  } catch (e) {
    if (e.code === "launch_locked" && !(e.data && e.data.code === "locked")) {
      // 业务门禁（一般不会由 /api/launch/unlock 返回）
      showGate();
    } else if (e.code === "locked") {
      // 锁定期内：更新倒计时，不误当成业务门禁
      startGateCountdown(Number((e.data && e.data.seconds) || 60));
      toastErr(e.message || "启动密码已锁定", 3600);
    } else {
      $("gateSecret").value = "";
      toast(e.message || "启动密码错误", 3200);
    }
  } finally {
    btn.loading = false;
    exitEnter("submitGate");
  }
}

/** 更新设置页启动密码区域。 */
function renderLaunchSection() {
  const cfg = !!state.launch_configured;
  $("launchOld").hidden = !cfg;
  $("launchOldLabel").hidden = !cfg;
  $("btnLaunchRemove").hidden = !cfg;
  $("launchHint").textContent = cfg
    ? "已设置：下次打开需先输入启动密码；连续输错 5 次将暂时锁定，锁定时间随次数递增（最长 60 分钟）。"
    : "未设置：任何人打开本工具都能看到连接列表。";
}

async function saveLaunchSecret() {
  if (!tryEnter(null, "saveLaunchSecret")) return;
  try {
    const newSecret = $("launchNew").value;
    const oldSecret = $("launchOld").value;
    const confirmSecret = $("launchNew2").value;
    if (!newSecret) { toast("请输入新启动密码"); return; }
    if (state.launch_configured && !oldSecret) { toast("请输入原启动密码"); return; }
    if (newSecret !== confirmSecret) { toast("两次输入的新密码不一致"); return; }
    try {
      const r = await api("POST", "/api/launch/set", { new_secret: newSecret, old_secret: oldSecret, remove: false });
      $("launchNew").value = ""; $("launchNew2").value = ""; $("launchOld").value = "";
      await loadState();
      toast(r.message || "已保存启动密码");
    } catch (e) {
      reportError("保存失败", e);
    }
  } finally { exitEnter("saveLaunchSecret"); }
}

async function removeLaunchSecret() {
  const oldSecret = $("launchOld").value;
  if (!oldSecret) { toast("请输入当前启动密码"); return; }
  if (!confirm("移除后打开本工具将不再询问启动密码，确定？")) return;
  try {
    const r = await api("POST", "/api/launch/set", { new_secret: "", old_secret: oldSecret, remove: true });
    $("launchOld").value = "";
    await loadState();
    toast(r.message || "已移除启动密码");
  } catch (e) { reportError("移除失败", e); }
}


// ---- 软件更新（Rust 版：/api/update/check 只检查不安装；「立即更新」交给更新器安装并重启）----
let pendingUpdateVersion = null;

function renderUpdateSection() {
  $("updCurrent").textContent = `当前版本 v${state.version || "—"}`;
}

async function checkUpdate() {
  if (!tryEnter(null, "updateCheck")) return;
  const btn = $("btnUpdateCheck");
  btn.loading = true;
  $("updHint").textContent = "正在检查新版本…";
  $("updHint").className = "hint";
  try {
    let r;
    try {
      r = await api("POST", "/api/update/check", {});
    } catch (e) {
      // 更新器返回 ok=false 时 HTTP 502，错误体里带 error 字段
      if (e.data && e.data.error) { r = e.data; } else { throw e; }
    }
    if (!r.ok) {
      $("updHint").textContent = `检查失败：${r.error || "未知原因"}（可稍后重试，或到发布页手动下载）`;
      $("updHint").className = "hint warn";
      return;
    }
    if (r.update_available) {
      pendingUpdateVersion = r.version;
      const mb = r.size ? `（约 ${(r.size / 1024 / 1024).toFixed(1)} MB）` : "";
      $("updHint").textContent = `发现新版本 v${r.version}${mb}。点击「立即更新」后将自动下载、校验并安装，程序会短暂关闭后自动重新打开。`;
      $("updHint").className = "hint ok";
      $("btnUpdateApply").hidden = false;
      toast(`发现新版本 v${r.version}`, 3000);
    } else {
      pendingUpdateVersion = null;
      $("btnUpdateApply").hidden = true;
      $("updHint").textContent = `已是最新版本（v${r.version || state.version || ""}）。`;
      $("updHint").className = "hint";
      toast("已是最新版本");
    }
  } catch (e) {
    $("updHint").textContent = `检查失败：${(e && e.message) || e}`;
    $("updHint").className = "hint warn";
    reportError("检查更新失败", e);
  } finally {
    btn.loading = false;
    exitEnter("updateCheck");
  }
}

async function applyUpdate() {
  if (!pendingUpdateVersion) return;
  // 防重入：连点会拉起多个 --once 更新器，并发关进程/装包
  if (!tryEnter(null, "updateApply")) return;
  const btn = $("btnUpdateApply");
  try {
    if (!confirm(`将更新到 v${pendingUpdateVersion}：程序会关闭并自动重新打开，未保存的编辑将丢失。继续？`)) return;
    btn.loading = true;
    // 让服务端拉起同目录更新器的 --once（有新版本即下载、安装、重启），随后本页面会随进程重启而断开
    await api("POST", "/api/update/apply", {});
    $("updHint").textContent = "正在下载并安装更新，程序即将重新启动…";
    $("updHint").className = "hint ok";
    btn.disabled = true;
  } catch (e) {
    // 服务端已给出中文原因（如「未找到更新器」）时直接展示，不退化成 HTTP 状态码
    const reason = (e && e.data && e.data.error) || (e && e.message) || String(e);
    $("updHint").textContent = `启动更新失败：${reason}`;
    $("updHint").className = "hint warn";
    toastErr(`启动更新失败：${reason}`, 3600);
  } finally {
    btn.loading = false;
    exitEnter("updateApply");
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
    $("srvElevTag").setAttribute("variant", s.elevated ? "success" : "neutral");
    const isWin = s.platform !== "linux";
    $("srvElevHint").textContent = isWin
      ? "修改开关/端口时由独立提权 helper 执行（会弹一次 UAC）"
      : "修改开关/端口需 root 权限（xrdp 服务由 systemd 管理）";
    $("srvHint").textContent = isWin
      ? "只读状态不需要管理员权限；改端口按「先放行新端口 → 再改注册表 → 最后删旧规则」执行，任一步失败自动回滚。"
      : "只读状态不需要 root；改端口按「ufw 先放行新端口 → 改 /etc/xrdp/xrdp.ini → 重启 xrdp 服务并确认监听 → 删旧端口规则」执行，失败自动回滚。";
    return s;
  } catch (e) {
    if (e.code !== "launch_locked") $("srvHint").textContent = "读取失败：" + e.message;
    return null;
  }
}

async function setLocalRdpEnabled(enabled) {
  if (!tryEnter(null, "srvOp")) { await loadLocalRdp(); return; }
  $("srvEnabled").disabled = true;
  $("btnSrvPort").loading = true;
  try {
    await api("POST", "/api/local-rdp/enabled", { enabled });
    toast(enabled ? "已启用远程桌面" : "已禁用远程桌面");
    await waitLocalRdp(enabled);
  } catch (e) {
    reportError("操作失败", e);
  } finally {
    $("srvEnabled").disabled = false;
    $("btnSrvPort").loading = false;
    exitEnter("srvOp");
    await loadLocalRdp();
  }
}

/** 轮询直到后端返回的监听状态与期望一致（直接读 status 对象，不回读正在编辑的输入框 DOM）。
 *  只有在「不在编辑端口输入框」时，才在最后一轮刷新输入框显示值。 */
async function waitLocalRdp(wantListening, timeoutMs = 6000) {
  const t0 = Date.now();
  let last = null;
  while (Date.now() - t0 < timeoutMs) {
    try {
      last = await api("GET", "/api/local-rdp/status");
      if (last.listening === wantListening) return last;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 300));
  }
  return last;
}

async function setLocalRdpPort() {
  if (!tryEnter(null, "srvOp")) { toast("上一个远程桌面操作正在进行中，请稍候"); await loadLocalRdp(); return; }
  const raw = String($("srvPort").value).trim();
  const port = Number(raw);
  if (!raw || !Number.isInteger(port) || port < 1 || port > 65535) {
    exitEnter("srvOp");
    toast("端口范围必须在 1 到 65535 之间");
    return;
  }
  $("btnSrvPort").loading = true;
  $("srvEnabled").disabled = true;
  let failed = false;
  try {
    await api("POST", "/api/local-rdp/port", { port });
    toast(`端口已改为 ${port}`);
  } catch (e) {
    failed = true;
    reportError("改端口失败", e);
  } finally {
    $("btnSrvPort").loading = false;
    $("srvEnabled").disabled = false;
    exitEnter("srvOp");
  }
  const st = await loadLocalRdp();
  if (!failed && st && st.listening !== true) {
    const after = await waitLocalRdp(true, 5000);
    await loadLocalRdp();
    if (!after || after.listening !== true) {
      toastErr(`端口已写入，但 ${port} 尚未监听（服务可能未启动或端口被占用）`, 3600);
    }
  }
}

// ---------- 分组覆盖 ----------
async function openGroup(group) {
  const g = (group || "").trim();
  if (!g) { toast("请先选择有分组的连接或筛选分组"); return; }
  currentGroup = g;
  $("gName").value = g;
  $("gResolution").value = "";
  $("gResEnable").checked = false;
  $("gCbEnable").checked = false; $("gCb").checked = false;
  $("gDrvEnable").checked = false; $("gDrv").checked = false; $("gDrvText").textContent = "关";
  $("gDlEnable").checked = false; $("gDriveLetter").value = "";
  try {
    const o = await api("GET", `/api/groups/${encodeURIComponent(g)}`);
    if (o) {
      if (o.resolution) { $("gResEnable").checked = true; $("gResolution").value = o.resolution; }
      if (o.redirect_clipboard !== null && o.redirect_clipboard !== undefined) {
        $("gCbEnable").checked = true; $("gCb").checked = !!o.redirect_clipboard;
      }
      if (o.redirect_local_drive !== null && o.redirect_local_drive !== undefined) {
        $("gDrvEnable").checked = true; $("gDrv").checked = !!o.redirect_local_drive;
        $("gDrvText").textContent = $("gDrv").checked ? "开" : "关";
      }
      if (o.local_drive_letter) { $("gDlEnable").checked = true; $("gDriveLetter").value = o.local_drive_letter; }
    }
  } catch (e) {
    if (e.code === "launch_locked") return;
  }
  dlgShow("dlgGroup");
}

async function saveGroup(clearAll = false) {
  const o = {};
  if (!clearAll) {
    if ($("gResEnable").checked) {
      const res = $("gResolution").value.trim();
      if (!res) { toast("勾选覆盖分辨率后请填写分辨率或「全屏」"); return; }
      o.resolution = res;
    }
    if ($("gCbEnable").checked) o.redirect_clipboard = !!$("gCb").checked;
    if ($("gDrvEnable").checked) o.redirect_local_drive = !!$("gDrv").checked;
    if ($("gDlEnable").checked) {
      const dl = $("gDriveLetter").value.trim();
      if (!dl) { toast("勾选覆盖盘符后请填写盘符或 *"); return; }
      o.local_drive_letter = dl;
    }
  }
  try {
    await api("PUT", `/api/groups/${encodeURIComponent(currentGroup)}`, o);
    dlgHide("dlgGroup");
    await loadOverrideGroups();
    renderGroups();
    renderRows();
    toast(clearAll || Object.keys(o).length === 0 ? "已清除该组覆盖" : "分组设置已保存");
  } catch (e) { reportError("保存失败", e); }
}

// ---------- 事件绑定 ----------
function bindEvents() {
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
      if (page === "settings") {
        loadSettings().then(() => { renderLaunchSection(); renderMasterSection(); renderUpdateSection(); }).catch((e) => reportError("读取设置失败", e));
      }
      if (page === "server") loadLocalRdp();
    });
  });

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
    if (v) $("setResolution").value = v; // 选「全屏」就写入字面量「全屏」，与自定义 1920*1080 区分
  });
  // 手动改输入框时同步预设下拉选中态
  $("setResolution").addEventListener("sl-input", () => {
    const v = $("setResolution").value.trim();
    $("setResolutionPreset").value = RESOLUTION_PRESETS.includes(v) ? v : "";
  });
  $("btnMasterSave").addEventListener("click", saveMaster);
  $("btnMasterRemove").addEventListener("click", removeMaster);
  $("btnBatchConnect").addEventListener("click", batchConnect);
  $("btnBackupExport").addEventListener("click", exportBackup);
  $("btnUpdateCheck").addEventListener("click", checkUpdate);
  $("btnUpdateApply").addEventListener("click", applyUpdate);
  $("btnBackupImport").addEventListener("click", () => $("backupFile").click());
  $("backupFile").addEventListener("change", async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    await importBackup(f);
    ev.target.value = "";
  });

  $("pickAll").addEventListener("change", (ev) => {
    const vis = visibleConnections();
    if (ev.target.checked) vis.forEach((c) => selectedIds.add(c.id));
    else vis.forEach((c) => selectedIds.delete(c.id));
    renderRows();
  });
  $("rows").addEventListener("change", (ev) => {
    if (ev.target.classList && ev.target.classList.contains("row-pick")) {
      const id = Number(ev.target.dataset.pick);
      if (ev.target.checked) selectedIds.add(id);
      else selectedIds.delete(id);
      const tr = ev.target.closest("tr[data-id]");
      if (tr) tr.classList.toggle("sel", ev.target.checked);
      updatePickAll(visibleConnections());
    }
  });

  $("btnNew").addEventListener("click", openNew);
  $("btnSave").addEventListener("click", saveEdit);
  $("btnCancel").addEventListener("click", openNew);   // 新建态=清空；编辑态=放弃编辑，两者都回到「新建连接」
  $("btnScan").addEventListener("click", scan);
  $("btnUnlock").addEventListener("click", () => { $("mPass").value = ""; dlgShow("dlgUnlock"); });
  $("btnGateOk").addEventListener("click", submitGate);
  $("gateSecret").addEventListener("keydown", (e) => { if (e.key === "Enter" && !$("btnGateOk").disabled) submitGate(); });
  $("fHost").addEventListener("keydown", (e) => { if (e.key === "Enter") saveEdit(); });
  $("mPass").addEventListener("keydown", (e) => { if (e.key === "Enter") unlock(); });
  $("btnLaunchSave").addEventListener("click", saveLaunchSecret);
  $("btnLaunchRemove").addEventListener("click", removeLaunchSecret);
  $("srvEnabled").addEventListener("sl-change", (e) => setLocalRdpEnabled(!!e.target.checked));
  $("btnSrvPort").addEventListener("click", setLocalRdpPort);
  $("btnSrvRefresh").addEventListener("click", loadLocalRdp);
  $("btnLock").addEventListener("click", lock);
  $("btnUnlockOk").addEventListener("click", unlock);
  $("btnUnlockCancel").addEventListener("click", () => dlgHide("dlgUnlock"));
  $("btnGroupSave").addEventListener("click", () => saveGroup(false));
  $("btnGroupClear").addEventListener("click", () => saveGroup(true));
  $("btnGroupCancel").addEventListener("click", () => dlgHide("dlgGroup"));
  $("btnGroupOverride").addEventListener("click", () => {
    const g = $("groupFilter").value || "";
    if (!g) { toast("请先在左侧分组下拉选择一个分组"); return; }
    openGroup(g);
  });
  $("gCb").addEventListener("sl-change", () => { $("gCbText").textContent = $("gCb").checked ? "开" : "关"; });
  $("gDrv").addEventListener("sl-change", () => { $("gDrvText").textContent = $("gDrv").checked ? "开" : "关"; });

  $("btnSaveSettings").addEventListener("click", async () => {
    try {
      await api("PUT", "/api/settings", collectSettings());
      await loadSettings();
      await loadConnections(); // sort_mode 可能变化，立即刷新列表顺序与拖拽可用性
      toast("设置已保存");
    } catch (e) { reportError("保存失败", e); }
  });

  $("filter").addEventListener("input", renderRows);
  $("groupFilter").addEventListener("sl-change", renderRows);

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

  // 双击行直接连接（忽略按钮/复选框/拖拽柄上的双击）
  $("rows").addEventListener("dblclick", (ev) => {
    if (ev.target.closest("button, sl-button, sl-dropdown, input, .drag-handle, .pick")) return;
    const tr = ev.target.closest("tr[data-id]");
    if (tr) connectConn(Number(tr.dataset.id));
  });

  // 门禁弹窗不可手动关闭（Esc / 右上角关闭按钮拦截）
  $("dlgLaunchGate").addEventListener("sl-request-close", (e) => e.preventDefault());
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
    if (!state.launch_unlocked) {
      showGate();
      return;
    }
    await loadSettings();
    await loadOverrideGroups();
    await loadConnections();
  } catch (e) {
    reportError("初始化失败", e);
  }
})();
