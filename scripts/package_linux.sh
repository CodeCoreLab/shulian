#!/usr/bin/env bash
# Linux 桌面包打包：.deb（Debian/Ubuntu/麒麟/UOS）+ AppImage（免安装）
#
# 用法（在仓库根目录执行；由 CI 的 build job 调用）：
#   scripts/package_linux.sh <rid> <server-bin> <helper-bin> <out-dir>
#     rid        linux-x64 | linux-arm64
#     server-bin 已编译的 shulian-server 路径
#     helper-bin 已编译的 shulian-helper 路径
#     out-dir    产物输出目录（得到 tolink-<ver>-{amd64,arm64}.deb 与 tolink-<ver>-{x86_64,aarch64}.AppImage）
#
# 设计要点：
# - 不引入 cargo-deb / fpm 等构建期依赖：用系统自带的 dpkg-deb + 手写 AppRun 组装 AppImage，
#   依赖越少 runner 上越不容易挂。
# - shulian-server 默认把 data.db 写在 exe 同目录；装进 /opt 后普通用户不可写，
#   所以启动脚本统一传 --db "$XDG_DATA_HOME/tolink/data.db"（不改源码，不改 Windows 行为）。
# - 单实例：若端口已被占用说明已有实例在跑，server 自己会报错退出；启动脚本把它的 SHULIAN_URL
#   交给 xdg-open（server 内部也会尝试打开浏览器，这里不重复做）。
set -euo pipefail

RID="${1:?rid}"; SRV="${2:?server-bin}"; HLP="${3:?helper-bin}"; OUT="${4:?out-dir}"
VER="${5:?version}"
case "$RID" in
  linux-x64)   ARCH=amd64; AI_ARCH=x86_64 ;;
  linux-arm64) ARCH=arm64; AI_ARCH=aarch64 ;;
  *) echo "未知 rid: $RID" >&2; exit 2 ;;
esac
ROOT="$PWD"
ICON_SRC="$ROOT/crates/tauri-shell/icons/icon.png"
[ -s "$ICON_SRC" ] || { echo "图标缺失: $ICON_SRC" >&2; exit 1; }
mkdir -p "$OUT"

# ---------- 公共文件 ----------
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
STAGE="$TMP/stage"
mkdir -p "$STAGE/opt/tolink" "$STAGE/usr/bin" "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/icons/hicolor/256x256/apps"
install -m 0755 "$SRV" "$STAGE/opt/tolink/shulian-server"
install -m 0755 "$HLP" "$STAGE/opt/tolink/shulian-helper"
install -m 0644 "$ICON_SRC" "$STAGE/usr/share/icons/hicolor/256x256/apps/tolink.png"

cat > "$STAGE/usr/bin/tolink" <<'EOF'
#!/usr/bin/env sh
# Tolink Linux 启动器：数据库放用户目录（/opt 不可写），服务起来后由 server 自行打开浏览器。
set -eu
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/tolink"
mkdir -p "$DATA_DIR"
exec /opt/tolink/shulian-server --db "$DATA_DIR/data.db" "$@"
EOF
chmod 0755 "$STAGE/usr/bin/tolink"

cat > "$STAGE/usr/share/applications/tolink.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Tolink
GenericName=Remote Desktop Connection Manager
GenericName[zh_CN]=远程桌面连接管理
Comment=Manage and launch RDP connections
Comment[zh_CN]=管理并快速发起 RDP 远程桌面连接
Exec=tolink
Icon=tolink
Terminal=false
Categories=Network;RemoteAccess;
Keywords=RDP;Remote Desktop;远程桌面;
StartupWMClass=tolink
EOF
chmod 0644 "$STAGE/usr/share/applications/tolink.desktop"

# ---------- .deb ----------
DEB="$OUT/tolink-$VER-$ARCH.deb"
mkdir -p "$TMP/deb/DEBIAN"
sed -e "s/@VER@/$VER/g" -e "s/@ARCH@/$ARCH/g" "$ROOT/scripts/linux/control.tpl" > "$TMP/deb/DEBIAN/control"
sed -e "s/@VER@/$VER/g" "$ROOT/scripts/linux/postinst.tpl" > "$TMP/deb/DEBIAN/postinst"
chmod 0755 "$TMP/deb/DEBIAN/postinst"
# dpkg-deb 要求控制目录与数据目录分离：数据目录 = stage 里除 DEBIAN 外的部分
cp -a "$STAGE"/. "$TMP/deb/"
# dpkg-deb 不允许 root 以外的 owner（非 root 打包时），统一归一化
fakeroot dpkg-deb --build -Zxz --root-owner-group "$TMP/deb" "$DEB" 2>/dev/null \
  || dpkg-deb --build -Zxz --root-owner-group "$TMP/deb" "$DEB"
echo "deb: $DEB"

# ---------- AppImage ----------
# 结构：AppRun（启动脚本）+ tolink.desktop + icon.png + usr/bin/{shulian-server,shulian-helper}
# 运行时无需 FUSE：APPIMAGE_EXTRACT_AND_RUN=1 可解压运行；也可直接 chmod +x 双击。
AI="$OUT/tolink-$VER-$AI_ARCH.AppImage"   # AppImage 社区惯例用 x86_64 / aarch64；.deb 用 Debian 命名 amd64 / arm64
AISTAGE="$TMP/appimage"
mkdir -p "$AISTAGE/usr/bin" "$AISTAGE/usr/share/applications" "$AISTAGE/usr/share/icons/hicolor/256x256/apps"
install -m 0755 "$SRV" "$AISTAGE/usr/bin/shulian-server"
install -m 0755 "$HLP" "$AISTAGE/usr/bin/shulian-helper"
install -m 0644 "$STAGE/usr/share/icons/hicolor/256x256/apps/tolink.png" "$AISTAGE/tolink.png"
cp "$STAGE/usr/share/applications/tolink.desktop" "$AISTAGE/"
# AppImage 内路径：Exec 指向 AppRun，AppRun 再调用 usr/bin 下的二进制
sed -i 's|^Exec=tolink$|Exec=tolink.AppImage|' "$AISTAGE/tolink.desktop"
sed -i 's|^Icon=tolink$|Icon=tolink|' "$AISTAGE/tolink.desktop"
cat > "$AISTAGE/AppRun" <<'EOF'
#!/usr/bin/env sh
# AppImage 入口：定位自身挂载目录，数据库放用户目录
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/tolink"
mkdir -p "$DATA_DIR"
exec "$HERE/usr/bin/shulian-server" --db "$DATA_DIR/data.db" "$@"
EOF
chmod 0755 "$AISTAGE/AppRun"
# 打包工具：优先系统 appimagetool，否则下载静态二进制（走 ghproxy 镜像，失败回退直连）
if ! command -v appimagetool >/dev/null 2>&1; then
  TOOL="$TMP/appimagetool-$AI_ARCH.AppImage"
  URL="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$AI_ARCH.AppImage"
  for P in "https://ghproxy.net/$URL" "https://gh-proxy.com/$URL" "$URL"; do
    if curl -fsSL --retry 2 -m 120 -o "$TOOL" "$P" && [ -s "$TOOL" ]; then echo "appimagetool: $P"; break; fi
    TOOL=""
  done
  [ -n "$TOOL" ] || { echo "appimagetool 下载失败" >&2; exit 1; }
  chmod +x "$TOOL"
else
  TOOL="$(command -v appimagetool)"
fi
ARCH="$AI_ARCH" ARCHTAG="$AI_ARCH" "$TOOL" --no-appstream "$AISTAGE" "$AI"
chmod +x "$AI"
echo "appimage: $AI"

# ---------- 校验 ----------
dpkg-deb --info "$DEB" | sed -n '1,12p'
dpkg-deb -c "$DEB" | awk '{print $1, $6, $3}' | grep -E "opt/tolink|usr/bin|desktop|png"
[ -s "$DEB" ] && [ -s "$AI" ]
echo "package_linux: OK"
