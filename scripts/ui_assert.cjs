// UI 断言（CI 冒烟用）：Tolink 前端页面真实渲染后，品牌图标必须加载成功，且页面无 4xx/5xx 资源。
//
// 为什么需要这个脚本（2026-12-31 事故）：
//   index.html 写 src="icon.svg" 而文件在 assets/icon.svg，Tauri 以 http://tauri.localhost/ 加载后
//   解析成 /icon.svg → 404 → 侧栏显示破图。服务层 healthz/401/200 冒烟全绿，这类 bug 只有真实渲染才能发现。
//
// 运行前提：shulian-server 已在本机某端口启动，环境变量 SMOKE_URL 为带 token 的页面地址
//   （形如 http://127.0.0.1:18998/#token=<hex>）。浏览器用 runner 自带的 Edge，不下载 chromium。
// 退出码：0 通过；2 图标未加载；3 页面存在 4xx/5xx；1 其他错误。
const path = require("path");

// playwright-core 由调用方（CI 步骤）在 RUNNER_TEMP 下安装；本地调试可设 PW_CORE 指向已装模块目录
const pwPath = process.env.PW_CORE
  ? path.join(process.env.PW_CORE, "playwright-core")
  : path.join(process.env.RUNNER_TEMP || ".", "node_modules", "playwright-core");
const { chromium } = require(pwPath);

(async () => {
  const url = process.env.SMOKE_URL;
  if (!url) { console.error("SMOKE_URL 未设置"); process.exit(1); }
  const browser = await chromium.launch({ channel: "msedge", headless: true });
  try {
    const page = await browser.newPage();
    const bad = [];
    page.on("response", (r) => { if (r.status() >= 400) bad.push(`${r.status()} ${r.url()}`); });
    await page.goto(url, { waitUntil: "networkidle", timeout: 30000 });
    await page.evaluate(() => document.fonts.ready);
    const r = await page.evaluate(() => {
      const img = document.querySelector("img.brand-mark");
      return img
        ? { src: img.getAttribute("src"), ok: img.complete && img.naturalWidth > 0, w: img.naturalWidth }
        : { src: null, ok: false, w: 0 };
    });
    console.log(`brand-mark: src=${r.src} loaded=${r.ok} naturalWidth=${r.w}`);
    console.log(`4xx/5xx responses: ${bad.length ? bad.join(" | ") : "none"}`);
    if (!r.ok) { console.error("UI ASSERT FAIL: 品牌图标未加载（src 路径错或资源缺失）"); process.exit(2); }
    if (bad.length) { console.error("UI ASSERT FAIL: 页面存在 4xx/5xx 资源"); process.exit(3); }
    console.log("UI OK: 品牌图标加载正常，页面资源全部 2xx");
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error("UI ASSERT ERROR:", e.message); process.exit(1); });
