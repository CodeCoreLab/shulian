#!/usr/bin/env bash
# 由 icons/icon.png 生成 macOS 图标 icons/icon.icns。
# 只用 macOS 系统自带工具（sips 缩放 + iconutil 组装），不依赖 Python/Pillow，
# 避开 runner 上系统 Python 的 externally-managed-environment 限制。
#
# 用法（CI 的 macos runner 内执行）：bash scripts/make_icns.sh
# 源图 256x256；512/1024 档位由 sips 放大。图标是单色线性图形，放大后可接受。
# 若将来提供 1024 源图，替换 icon.png 后重跑即可。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ICONS="$ROOT/crates/tauri-shell/icons"
SRC="$ICONS/icon.png"
OUT="$ICONS/icon.icns"

if [[ "$(uname)" != "Darwin" ]]; then
  echo "make_icns: 仅需在 macOS 上运行（依赖 iconutil），跳过" >&2
  exit 0
fi
command -v sips >/dev/null || { echo "缺少 sips" >&2; exit 1; }
command -v iconutil >/dev/null || { echo "缺少 iconutil" >&2; exit 1; }
[[ -f "$SRC" ]] || { echo "源图不存在: $SRC" >&2; exit 1; }

TMP="$(mktemp -d -t tolink-iconset)"
trap 'rm -rf "$TMP"' EXIT
ICONSET="$TMP/icon.iconset"
mkdir -p "$ICONSET"

for s in 16 32 128 256 512; do
  sips -z "$s" "$s" "$SRC" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z "$d" "$d" "$SRC" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done

iconutil -c icns "$ICONSET" -o "$OUT"
echo "make_icns: $OUT ($(stat -f%z "$OUT") bytes)"
