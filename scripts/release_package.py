#!/usr/bin/env python3
"""Tolink（Rust 版）发布打包脚本（替代 .NET launcher 打包链，无 .NET 依赖）。

产出（--output-dir 下）：
  <asset_prefix>-<version>-setup.exe   NSIS 安装包（Rust 版）（含 payload + StarCodeDevUpdater.exe + update-config.json）
  <asset_prefix>-<version>-win-x64.zip 便携压缩包（解压即用，内含全部 4 个 exe + WebView2Loader.dll + 配置）
  update.json                          更新清单（schema=1）
  update.json.sig                      Ed25519 签名（未提供 --private-key 时不生成，表示 dry-run 产物）
  SHA256SUMS.txt                       上述产物的 sha256 汇总

目录约定（解压 zip 或安装后）：
  StarCodeDevUpdater.exe  更新器/启动器（读同目录 update-config.json，拉起 executable=shulian.exe）
  shulian.exe             Tauri 2 桌面主程序
  shulian-server.exe      独立 Web 服务模式服务端（可选直接运行）
  shulian-helper.exe      提权辅助（requireAdministrator，必须与主程序同目录同名）
  WebView2Loader.dll      Tauri 壳依赖（MSVC 构建同样在 release 目录生成）

用法示例（CI / 本机）：
  python scripts/release_package.py --payload-from-build --version 0.1.0 \
      --output-dir dist/release --makensis /path/to/makensis.exe
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

DEFAULT_PUBLIC_KEY = "kaTiXTvf+Llh4ph17auDvGmud80WBLU245h6hNFPYV4="  # Tolink Rust 版专用签名公钥
CORE_FILES = [
    "StarCodeDevUpdater.exe",
    "shulian.exe",
    "shulian-helper.exe",
    "shulian-server.exe",
    "WebView2Loader.dll",
]


def find_makensis(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_dir():
            p = p / ("Bin" if (p / "Bin").is_dir() else "") / "makensis.exe"
        if p.is_file():
            return p
        raise SystemExit(f"makensis 不存在: {p}")
    which = shutil.which("makensis.exe") or shutil.which("makensis")
    if which:
        return Path(which)
    candidates = [
        Path(os.environ.get("LOCALAPPDATA", "")) / "tauri/NSIS/makensis.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/NSIS/makensis.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "NSIS/makensis.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "NSIS/makensis.exe",
        Path("/usr/bin/makensis"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    # choco 的 nsis 包有时放在 lib\nsis\tools\NSIS 下
    for extra in [Path(r"C://ProgramData//chocolatey//lib"), Path(os.environ.get("USERPROFILE", "")) / "AppData/Local/Microsoft/WinGet/Packages"]:
        if extra.is_dir():
            hits = sorted(extra.rglob("makensis.exe"))
            if hits:
                return hits[0]
    raise SystemExit("找不到 makensis.exe（请通过 --makensis 指定路径）")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_update_config(args, out_dir: Path) -> dict:
    cfg = {
        "tool_id": args.tool_id,
        "tool_name": args.tool_name,
        "version": args.version,
        "repository": args.repository,
        "asset_prefix": args.asset_prefix,
        "executable": args.executable,
        "arguments": args.args_list,
        "processes": args.processes or [args.executable, "shulian-server.exe"],
        "public_key": args.public_key,
        "update_seconds": args.update_seconds,
        "release_tag": args.channel_tag or None,
        "launch_on_start": not args.no_launch_on_start,
        "mirrors": args.mirrors,
    }
    # 配置必须能通过 Rust 端 validate_config 同等规则：严格版本号、相对文件名等
    if not re.fullmatch(r"\d+\.\d+\.\d+", cfg["version"]):
        raise SystemExit(f"version 必须是严格 x.y.z: {cfg['version']}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", cfg["tool_id"]):
        raise SystemExit(f"tool_id 不合法: {cfg['tool_id']}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", cfg["asset_prefix"]):
        raise SystemExit(f"asset_prefix 不合法: {cfg['asset_prefix']}")
    if len(base64.b64decode(cfg["public_key"], validate=True)) != 32:
        raise SystemExit("public_key 必须是 32 字节 Base64")
    if not args.channel_tag and cfg["release_tag"] is not None:
        raise SystemExit("内部错误: 未指定 channel-tag 时 update-config.json.release_tag 必须为 None")
    (out_dir / "update-config.json").write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return cfg


def sign_manifest(manifest_path: Path, sig_path: Path, private_b64: str, public_b64: str) -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError as e:
        raise SystemExit("签名需要 python cryptography（pip install cryptography）") from e

    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = (
        f"{m['tool_id']}\n{m['version']}\n{m['asset']}\n{m['sha256']}\n{m['size']}\n"
    ).encode("utf-8")
    private = base64.b64decode(private_b64, validate=True)
    public = base64.b64decode(public_b64, validate=True)
    if len(private) != 32 or len(public) != 32:
        raise SystemExit("Ed25519 密钥长度必须为 32 字节")
    key = Ed25519PrivateKey.from_private_bytes(private)
    derived_pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if derived_pub != public:
        raise SystemExit("私钥对应的公钥与 update-config.json 中的 public_key 不匹配，拒绝签名")
    sig = key.sign(payload)
    Ed25519PublicKey.from_public_bytes(public).verify(sig, payload)
    sig_path.write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="ascii")


def _force_utf8_stdout() -> None:
    """Windows runner/CI 的控制台代码页常为 936（GBK），print 中文会 UnicodeEncodeError；
    统一把 stdout/stderr 切到 UTF-8（errors=replace），不依赖系统区域设置。"""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main() -> None:
    _force_utf8_stdout()
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--payload-dir", type=Path, help="已组装好的 payload 目录（与 --payload-from-build 二选一）")
    p.add_argument(
        "--payload-from-build",
        type=Path,
        help="从 cargo target/release 目录组装 payload（自动带上 WebView2Loader.dll / icon.ico）",
    )
    p.add_argument("--makensis", default=None, help="makensis.exe 路径")
    p.add_argument("--tool-id", default="tolink")
    p.add_argument("--tool-name", default="Tolink")
    p.add_argument("--repository", default="CodeCoreLab/tolink")
    p.add_argument("--asset-prefix", default="tolink")
    p.add_argument("--executable", default="shulian.exe")
    p.add_argument("--arg", dest="args_list", action="append", default=[], help="传给主程序的单个参数，可多次指定（支持以 - 开头）")
    p.add_argument("--processes", nargs="*", default=None)
    p.add_argument("--public-key", default=DEFAULT_PUBLIC_KEY)
    p.add_argument("--update-seconds", type=int, default=1800)
    p.add_argument("--release-tag", default="", help="Release tag 名（写进 update.json.tag，默认 v<version>）")
    p.add_argument("--channel-tag", default="", help="固定更新频道 tag（写进 update-config.json.release_tag；默认空 = 跟随 latest 频道）")
    p.add_argument(
        "--mirrors",
        nargs="*",
        default=["https://ghproxy.net", "https://gh-proxy.com"],
        help="预置 GitHub 加速镜像前缀列表（写进 update-config.json.mirrors；默认 ghproxy.net、gh-proxy.com）",
    )
    p.add_argument("--no-launch-on-start", action="store_true")
    p.add_argument("--require-admin", action="store_true", help="安装包是否请求管理员权限（默认 user 即可，因写 %LOCALAPPDATA%）".replace("%", "%%"))
    p.add_argument("--no-shortcuts", action="store_true")
    p.add_argument("--private-key", default=os.environ.get("STARCODEDEV_SIGNING_PRIVATE_KEY", ""))
    p.add_argument("--nsis-script", type=Path, default=Path(__file__).resolve().parent / "installer.nsi")
    p.add_argument("--icon", type=Path, default=Path(__file__).resolve().parents[1] / "crates/tauri-shell/icons/icon.ico", help="安装包与快捷方式图标")
    args = p.parse_args()

    icon = args.icon.resolve()
    if not icon.is_file():
        raise SystemExit(f"图标不存在: {icon}")

    out_dir = args.output_dir.resolve()
    if out_dir.exists():
        # 只清本脚本负责命名的产物与临时 payload，不删用户放入目录的其它文件
        for item in list(out_dir.iterdir()):
            if item.name.startswith("_payload") or item.name == "package-config.nsh" or item.suffix in (".json", ".sig") or item.name in (
                "SHA256SUMS.txt",
            ) or item.name.endswith("-setup.exe") or item.name.endswith("-win-x64.zip"):
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)

    if bool(args.payload_dir) == bool(args.payload_from_build):
        raise SystemExit("--payload-dir 与 --payload-from-build 必须二选一")

    payload = Path(tempfile.mkdtemp(prefix="tolink-payload-", dir=str(out_dir)))
    try:
        if args.payload_from_build:
            build_dir = args.payload_from_build.resolve()
            for name in CORE_FILES:
                src = build_dir / name
                if not src.is_file():
                    raise SystemExit(f"构建产物缺失: {src}")
                shutil.copy2(src, payload / name)
            icon_src = icon
            shutil.copy2(icon_src, payload / "icon.ico")
        else:
            for item in args.payload_dir.resolve().iterdir():
                dst = payload / item.name
                if item.is_dir():
                    shutil.copytree(item, dst)
                else:
                    shutil.copy2(item, dst)

        if args.payload_dir:
            shutil.copy2(icon, payload / "icon.ico")

        build_update_config(args, payload)

        # payload-manifest.txt（LF、反斜杠相对路径、不含自身），供升级/卸载按清单删旧文件
        rel_files = sorted(
            str(f.relative_to(payload)).replace("/", "\\")
            for f in payload.rglob("*")
            if f.is_file()
        )
        # 写死 LF：Windows 上 write_text 默认把 \n 变 CRLF，NSIS 按 CR 处理会砍错字符导致卸载删不掉文件
        (payload / "payload-manifest.txt").write_bytes(
            ("\n".join(rel_files) + "\n").encode("utf-8")
        )

        setup_name = f"{args.asset_prefix}-{args.version}-setup"
        setup_path = out_dir / f"{setup_name}.exe"
        zip_path = out_dir / f"{args.asset_prefix}-{args.version}-win-x64.zip"

        nsh_lines = [
            f'!define APP_ID "{args.tool_id}"',
            f'!define APP_NAME "{args.tool_name}"',
            f'!define APP_VERSION "{args.version}"',
            f'!define PAYLOAD_DIR "{payload.as_posix()}"',
            f'!define SETUP_NAME "{setup_name}"',
            f'!define OUT_FILE "{setup_path.as_posix()}"',
            f'!define APP_ICON "{args.executable}"',
            f'!define SETUP_ICON "{icon.as_posix()}"',
        ]
        if args.require_admin:
            nsh_lines.append("!define REQUEST_EXEC_LEVEL admin")
        if args.no_shortcuts:
            nsh_lines.append("!define NO_SHORTCUTS 1")
        nsh_file = out_dir / "package-config.nsh"
        # UTF-8 BOM：兼容含中文的 APP_NAME 路径
        nsh_file.write_text("\r\n".join(nsh_lines) + "\r\n", encoding="utf-8-sig")

        makensis = find_makensis(args.makensis)
        subprocess.run(
            [str(makensis), "-V2", "-INPUTCHARSET", "UTF8", f"-DCONFIG_NSH={nsh_file}", str(args.nsis_script.resolve())],
            check=True,
            cwd=str(out_dir),
        )
        if not setup_path.is_file():
            raise SystemExit("NSIS 未产出安装包")

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for f in sorted(payload.rglob("*")):
                if f.is_file():
                    zf.write(f, arcname=str(f.relative_to(payload)).replace("\\", "/"))

        manifest = {
            "schema": 1,
            "tool_id": args.tool_id,
            "version": args.version,
            "asset": setup_path.name,
            "sha256": sha256_file(setup_path),
            "size": setup_path.stat().st_size,
            "repository": args.repository,
            "tag": args.release_tag or f"v{args.version}",
        }
        manifest_path = out_dir / "update.json"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        sig_path = out_dir / "update.json.sig"
        if args.private_key:
            sign_manifest(manifest_path, sig_path, args.private_key, args.public_key)
            print("Ed25519 签名已生成并自验通过: update.json.sig")
        else:
            print("未提供 --private-key / STARCODEDEV_SIGNING_PRIVATE_KEY：按 dry-run 处理，不生成 .sig")

        sums = [setup_path.name, zip_path.name, "update.json"]
        if sig_path.is_file():
            sums.append("update.json.sig")
        lines = [f"{sha256_file(out_dir / n)}  {n}" for n in sums]
        (out_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")

        for n in sums:
            p_out = out_dir / n
            print(f"{p_out.name}\t{p_out.stat().st_size} bytes")
    finally:
        shutil.rmtree(payload, ignore_errors=True)
        nsh_file = out_dir / "package-config.nsh"
        if nsh_file.exists():
            nsh_file.unlink()


if __name__ == "__main__":
    main()
