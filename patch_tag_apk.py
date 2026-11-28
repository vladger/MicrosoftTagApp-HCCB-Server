#!/usr/bin/env python3
"""
Microsoft Tag APK Endpoint Patcher
----------------------------------
Reconfigures the Resolution, Feeds, Content, and Help server URLs in tag.apk
so the original Microsoft Tag Android app communicates with your self-hosted
replacement server, leaving an unsigned rebuilt APK in the same folder.

Patches:
  1. assets/services.xml (Resolution, Feeds, Help, Content)
  2. smali/com/microsoft/tag/api/c.smali
  3. smali/com/microsoft/tag/api/g.smali

Requirements:
  - apktool (in PATH)

Usage:
  python patch_tag_apk.py --apk tag.apk --url http://192.168.0.71:516
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

OLD_RS_URL = "http://rs.tag.microsoft.com"
OLD_FEEDS_URL = "http://tm.tag.microsoft.com/feeds/"
OLD_HELP_URL = "http://mobile.microsoft.com/tag/Help/"
OLD_CONTENT_URL = "http://tagprodtrixstore.blob.core.windows.net/content/"


def resolve_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"{name} not found in PATH.")
    return found


def run(cmd: list[str]) -> None:
    resolved = shutil.which(cmd[0]) or cmd[0]
    full_cmd = [resolved] + cmd[1:]
    print("+", " ".join(full_cmd))
    use_shell = os.name == "nt" and resolved.lower().endswith((".bat", ".cmd"))
    subprocess.run(full_cmd, check=True, shell=use_shell)


def replace_in_file(path: Path, old: str, new: str) -> int:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count > 0:
        path.write_text(text.replace(old, new), encoding="utf-8")
    return count


def patch_apk(apk_path: Path, new_url: str, out_apk: Path) -> None:
    apk_path = apk_path.resolve()
    out_apk = out_apk.resolve()

    if not apk_path.exists():
        raise FileNotFoundError(f"Input APK not found: {apk_path}")

    resolve_tool("apktool")

    clean_url = new_url.rstrip("/")
    if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
        raise ValueError("URL must start with http:// or https://")

    work_dir = apk_path.parent / "_tag_patch_work"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        dec_dir = work_dir / "decoded"

        # 1. Decompile APK
        run(["apktool", "d", "-f", "-o", str(dec_dir), str(apk_path)])

        # 2. Patch services.xml and smali files
        services_xml = dec_dir / "assets" / "services.xml"
        c_smali = dec_dir / "smali" / "com" / "microsoft" / "tag" / "api" / "c.smali"
        g_smali = dec_dir / "smali" / "com" / "microsoft" / "tag" / "api" / "g.smali"

        n_xml = 0
        if services_xml.exists():
            n_xml += replace_in_file(services_xml, OLD_RS_URL + "/", clean_url + "/")
            n_xml += replace_in_file(services_xml, OLD_FEEDS_URL, clean_url + "/feeds/")
            n_xml += replace_in_file(services_xml, OLD_HELP_URL, clean_url + "/tag/Help/")
            n_xml += replace_in_file(services_xml, OLD_CONTENT_URL, clean_url + "/content/")

        n_c = replace_in_file(c_smali, OLD_RS_URL, clean_url) if c_smali.exists() else 0
        n_g = replace_in_file(g_smali, OLD_RS_URL, clean_url) if g_smali.exists() else 0
        print(f"Patched occurrences -> services.xml: {n_xml}, c.smali: {n_c}, g.smali: {n_g}")

        if n_xml + n_c + n_g == 0:
            raise RuntimeError("No occurrences of Microsoft Tag endpoints found in APK.")

        # 3. Rebuild unsigned APK directly to out_apk
        run(["apktool", "b", str(dec_dir), "-o", str(out_apk)])
    finally:
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)

    print(f"\nDone! Patched unsigned APK written to: {out_apk}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Patch Microsoft Tag APK server URLs")
    parser.add_argument("--apk", required=True, help="Path to original tag.apk")
    parser.add_argument("--url", required=True, help="New server base URL (e.g. http://192.168.0.71:516)")
    parser.add_argument("--out", default=None, help="Output unsigned APK path (default: <apk>_patched.apk in same folder)")
    args = parser.parse_args()

    apk_path = Path(args.apk).resolve()
    out_apk = Path(args.out) if args.out else apk_path.with_name(f"{apk_path.stem}_patched.apk")

    try:
        patch_apk(apk_path, args.url, out_apk)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()