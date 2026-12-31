// UI 断言（CI 冒烟用）：Tolink 前端页面真实渲染后，品牌图标必须加载成功、页面无 4xx/5xx 资源，
// 且连接页在两个关键视口下布局正确。
//
// 为什么需要这个脚本（2026-12-31 两次事故）：
//   ① index.html 写 src="icon.svg" 而文件在 assets/icon.svg，Tauri 以 http://tauri.localhost/ 加载后
//      解析成 /icon.svg → 404 → 侧栏显示破图。服务层 healthz/401/200 冒烟全绿，这类 bug 只有真实渲染才能发现。
//   ② 连接页堆叠断点 1320 定得偏高，1280/1300 宽的视口一打开就是「表单占满首屏、列表被顶到下面」
//      （Tauri 窗口边框 + 系统缩放会让 CSS 视口小于屏幕分辨率）。
//
// 运行前提：shulian-server 已在本机某端口启动，环境变量 SMOKE_URL 为带 token 的页面地址
//   （形如 http://127.0.0.1:18998/#token=<hex>）。浏览器用 runner 自带的 Edge，不下载 chromium。
// 退出码：0 通过；2 图标未加载；3 页面存在 4xx/5xx；4 1366 下未并排；5 表单输入框撑破卡片；
//        6 1280 下列表未在首屏可见；1 其他错误。
const path = require("path");

// playwright-core 由调用方（CI 步骤）在 RUNNER_TEMP 下安装；本地调试可设 PW_CORE 指向已装模块目录
const pwPath = process.env.PW_CORE
  ? path.join(process.env.PW_CORE, "playwright-core")
  : path.join(process.env.RUNNER_TEMP || ".", "node_modules", "playwright-core");
const { chromium } = require(pwPath);

// 等 Shoelace 组件 upgrade 完成：未 upgrade 时量到的是裸文字，布局全是 0。
// 只等可见组件——隐藏页（#page-settings[hidden]）里的 custom element 不会被浏览器 upgrade，
// 等「全部 upgrade」会在随机时序下超时。
function allVisibleUpgraded() {
  const els = [...document.querySelectorAll("sl-input, sl-button, sl-select")].filter((e) => e.offsetParent !== null);
  return els.length > 0 && els.every((e) => e.shadowRoot);
}
async function waitUpgraded(page) {
  await page.waitForFunction(allVisibleUpgraded, { timeout: 15000 });
}

// 量连接页布局：并排 / 输入框溢出 / 列表首屏可见 / 「更多」按钮可见
function measure() {
  const rect = (el) => { const b = el.getBoundingClientRect(); return { x: b.x, y: b.y, right: b.right, w: b.width }; };
  const form = document.querySelector("#connFormCard");
  const list = document.querySelector(".conn-list-col");
  const listCard = document.querySelector(".conn-list-col .conn-card");
  const formRect = form && rect(form);
  const listRect = list && rect(list);
  // 并排 = 列表列在表单列右侧（x 更大），而非在其下方
  const sideBySide = !!(formRect && listRect) && listRect.x > formRect.x + 10;
  // 表单内任一 sl-input 右边缘超出卡片内容区（扣右内边距）即为撑破
  let inputOverflow = 0;
  if (form) {
    const limit = formRect.right - parseFloat(getComputedStyle(form).paddingRight);
    for (const el of document.querySelectorAll("#connFormCard sl-input")) {
      inputOverflow = Math.max(inputOverflow, Math.round(rect(el).right - limit));
    }
  }
  // 「更多」图标按钮是否在列表卡片可视区内（空表时无此元素，记 null 不参与断言）
  const ib = document.querySelector("table.conn tbody sl-dropdown sl-icon-button");
  const moreVisible = ib && listCard ? rect(ib).right <= rect(listCard).right : null;
  return { sideBySide, inputOverflow, moreVisible, listY: listRect ? Math.round(listRect.y) : null, vh: window.innerHeight };
}

// 打开页面并等组件 upgrade。偶发 goto 挂起时重试一次（换新 page），避免把网络抖动误报成布局故障。
async function openReady(browser, url, viewport) {
  let lastErr;
  for (let attempt = 1; attempt <= 2; attempt++) {
    const page = await browser.newPage({ viewport });
    try {
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: 15000 });
      await page.evaluate(() => document.fonts.ready);
      await waitUpgraded(page);
      return page;
    } catch (e) {
      lastErr = e;
      console.log(`open ${viewport.width}x${viewport.height} attempt ${attempt} failed: ${e.message.split("\n")[0]}`);
      await page.close().catch(() => {});
    }
  }
  throw lastErr;
}

(async () => {
  const url = process.env.SMOKE_URL;
  if (!url) { console.error("SMOKE_URL 未设置"); process.exit(1); }
  const browser = await chromium.launch({ channel: "msedge", headless: true });
  try {
    // ---- 视口 1：1366×768（办公屏主分辨率）—— 必须并排，输入框不得撑破卡片 ----
    const page = await openReady(browser, url, { width: 1366, height: 768 });
    const bad = [];
    page.on("response", (r) => { if (r.status() >= 400) bad.push(`${r.status()} ${r.url()}`); });
    const img = await page.evaluate(() => {
      const img = document.querySelector("img.brand-mark");
      return img
        ? { src: img.getAttribute("src"), ok: img.complete && img.naturalWidth > 0, w: img.naturalWidth }
        : { src: null, ok: false, w: 0 };
    });
    const m1 = await page.evaluate(measure);
    await page.close();

    // ---- 视口 2：1280×720（Tauri 窗口边框/缩放后的实际视口）—— 允许堆叠，但列表必须首屏可见 ----
    const page2 = await openReady(browser, url, { width: 1280, height: 720 });
    const m2 = await page2.evaluate(measure);
    await page2.close();

    console.log(`brand-mark: src=${img.src} loaded=${img.ok} naturalWidth=${img.w}`);
    console.log(`layout@1366: sideBySide=${m1.sideBySide} inputOverflow=${m1.inputOverflow}px moreVisible=${m1.moreVisible}`);
    console.log(`layout@1280: sideBySide=${m2.sideBySide} listY=${m2.listY} (viewport h=${m2.vh}) moreVisible=${m2.moreVisible}`);
    console.log(`4xx/5xx responses: ${bad.length ? bad.join(" | ") : "none"}`);

    if (!img.ok) { console.error("UI ASSERT FAIL: 品牌图标未加载（src 路径错或资源缺失）"); process.exit(2); }
    if (bad.length) { console.error("UI ASSERT FAIL: 页面存在 4xx/5xx 资源"); process.exit(3); }
    if (!m1.sideBySide) { console.error("UI ASSERT FAIL: 1366×768 下连接页未并排（断点回归，参考 app.css .conn-layout 注释）"); process.exit(4); }
    if (m1.inputOverflow > 0) { console.error(`UI ASSERT FAIL: 1366 下表单输入框撑破卡片 ${m1.inputOverflow}px`); process.exit(5); }
    if (m1.moreVisible === false) { console.error("UI ASSERT FAIL: 1366 下「更多」按钮被挤出可视区"); process.exit(5); }
    if (m2.listY === null || m2.listY >= m2.vh) { console.error(`UI ASSERT FAIL: 1280×720 下连接列表顶部 y=${m2.listY} 不在首屏（表单占满首屏）`); process.exit(6); }
    if (m2.inputOverflow > 0 || m2.moreVisible === false) { console.error(`UI ASSERT FAIL: 1280 下溢出 input=${m2.inputOverflow}px more=${m2.moreVisible}`); process.exit(5); }
    console.log("UI OK: 图标加载正常，1366 并排无溢出，1280 列表首屏可见，资源全部 2xx");
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error("UI ASSERT ERROR:", e.message); process.exit(1); });
