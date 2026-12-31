#!/usr/bin/env python3
"""由 icons/icon.png 生成 macOS 图标 icons/icon.icns（在 macOS 上运行，依赖系统 iconutil）。

用法（CI 的 macos runner 内执行）：
    python3 scripts/make_icns.py
产物：crates/tauri-shell/icons/icon.icns（供 tauri bundler 打 dmg 时使用）。
源图只有 256x256，512/1024 档位由 Lanczos 放大得到——图标是单色线性图形，
放大后视觉质量可接受；若将来提供 1024 源图，替换 icon.png 后重跑本脚本即可。
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONS = os.path.join(ROOT, "crates", "tauri-shell", "icons")
SRC = os.path.join(ICONS, "icon.png")
OUT = os.path.join(ICONS, "icon.icns")


def main() -> int:
    if sys.platform != "darwin":
        print("make_icns: 仅需在 macOS 上运行（依赖 iconutil），跳过", file=sys.stderr)
        return 0
    try:
        from PIL import Image
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "pillow"], check=True)
        from PIL import Image

    im = Image.open(SRC).convert("RGBA")
    tmp = tempfile.mkdtemp(prefix="tolink-iconset-")
    iconset = os.path.join(tmp, "icon.iconset")
    os.makedirs(iconset)
    for s in (16, 32, 128, 256, 512):
        im.resize((s, s), Image.LANCZOS).save(os.path.join(iconset, f"icon_{s}x{s}.png"))
        im.resize((s * 2, s * 2), Image.LANCZOS).save(
            os.path.join(iconset, f"icon_{s}x{s}@2x.png"))
    subprocess.run(["iconutil", "-c", "icns", iconset, "-o", OUT], check=True)
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"make_icns: {OUT} ({os.path.getsize(OUT)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
