#!/usr/bin/env python3
# ============================================================
# apt_sources_dump.py
# Author: Dark-Helyx
# Purpose: Auto-detect the OS (Debian / Linux Mint) and dump the
#          APT source configuration.
#            - Debian: DUMP ONLY, files are left untouched.
#            - Mint:   uncomment commented-out repo lines
#                      ("#deb ...", "# deb-src ...") so important
#                      updates are restored, then run apt update.
#          A backup of every touched file is made first.
# Run as root: sudo python3 apt_sources_dump.py
#   Dry run:   sudo python3 apt_sources_dump.py --dry-run
#   No apt:    sudo python3 apt_sources_dump.py --no-update
# ============================================================

import os
import re
import sys
import glob
import shutil
import subprocess
from datetime import datetime


SOURCE_PATHS = [
    "/etc/apt/sources.list",
    "/etc/apt/sources.list.d/*.list",
    "/etc/apt/sources.list.d/*.sources",        # Debian 12+ deb822 (left alone)
    "/etc/apt/sources.list.d/*.sources.list",
]

MINT_SOURCE = "/etc/apt/sources.list.d/official-package-repositories.list"

# Only uncomment lines that are actually repo definitions,
# so English comments containing the word "deb" are not touched.
REPO_LINE = re.compile(r"^(\s*)#\s*(deb|deb-src)\s+", re.IGNORECASE)

DRY_RUN = "--dry-run" in sys.argv
NO_UPDATE = "--no-update" in sys.argv


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return r.stdout.strip()
    except Exception:
        return ""


def detect_os():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip().strip('"')
    except OSError:
        pass

    ident = info.get("ID", "").lower()
    name = info.get("NAME", "")
    like = info.get("ID_LIKE", "").lower()
    pretty = info.get("PRETTY_NAME", name or "Unknown")

    if "mint" in ident or "mint" in name.lower() or os.path.exists(MINT_SOURCE):
        return "mint", pretty
    if "debian" in ident or "debian" in like or "debian" in name.lower():
        return "debian", pretty
    if "ubuntu" in ident or "ubuntu" in like:
        return "ubuntu", pretty
    return "unknown", pretty


def read_file(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError as e:
        return f"<could not read: {e}>"


def collect_sources(include_deb822=True):
    files, seen = [], set()
    for pattern in SOURCE_PATHS:
        if not include_deb822 and pattern.endswith("*.sources"):
            continue
        for path in sorted(glob.glob(pattern)):
            if os.path.isfile(path) and path not in seen:
                seen.add(path)
                files.append(path)
    return files


def uncomment_repo_lines(text):
    """Remove the leading '#' from repo lines. Returns (new_text, count)."""
    out, count = [], 0
    for line in text.splitlines(keepends=True):
        m = REPO_LINE.match(line)
        if m:
            line = line[:m.start()] + line[m.start():].lstrip()
            line = re.sub(r"^\s*#\s*", "", line, count=1)
            count += 1
        out.append(line)
    return "".join(out), count


def fix_mint_sources(files, backup_dir):
    print("\n[*] Mint mode: uncommenting disabled repo lines")
    touched = 0
    for path in files:
        # deb822 .sources files use '#' differently - don't rewrite them
        if path.endswith(".sources"):
            continue

        original = read_file(path)
        updated, count = uncomment_repo_lines(original)
        if count == 0:
            continue

        print(f"    [+] {path}: re-enabled {count} repo line(s)")
        if DRY_RUN:
            for line in updated.splitlines():
                if REPO_LINE.match(" " + line) is None and line.strip().startswith(("deb ", "deb-src ")):
                    print(f"        {line.strip()}")
            touched += 1
            continue

        shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path) + ".bak"))
        with open(path, "w") as f:
            f.write(updated)
        touched += 1

    if touched == 0:
        print("    [*] No commented-out repo lines found.")


def main():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Run as root: sudo python3 apt_sources_dump.py")

    family, pretty = detect_os()
    print("=" * 60)
    print("HelyxCyber APT Sources Dump")
    print("=" * 60)
    print(f"[*] Detected OS:  {pretty}")
    print(f"[*] Family:       {family}")
    print(f"[*] Kernel:       {run('uname -r')}")
    print(f"[*] Codename:     {run('lsb_release -cs 2>/dev/null') or 'n/a'}")
    if DRY_RUN:
        print("[*] DRY RUN - no files will be modified")

    files = collect_sources()
    if not files:
        print("[!] No APT source files found.")
        return

    report_dir = os.path.expanduser("~/Desktop")
    if not os.path.isdir(report_dir):
        report_dir = "/tmp"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = os.path.join(report_dir, f"apt_sources_backup_{stamp}")
    os.makedirs(backup_dir, exist_ok=True)

    if family == "mint":
        fix_mint_sources(files, backup_dir)

    # Dump AFTER any change, so the report shows the final state
    report_path = os.path.join(report_dir, f"apt_sources_{family}_{stamp}.txt")
    with open(report_path, "w") as out:
        out.write(f"APT source dump - {pretty}\n")
        out.write(f"Family: {family}\n")
        out.write(f"Generated: {datetime.now()}\n")
        out.write("=" * 70 + "\n\n")
        for path in files:
            header = f"--- {path} ---"
            print("\n" + header)
            out.write(header + "\n")
            content = read_file(path)
            print(content if content.strip() else "    <empty>")
            out.write(content + "\n\n")
        if family == "mint" and os.path.exists(MINT_SOURCE):
            out.write("\n[Mint: official-package-repositories.list is the active repo file]\n")

    print(f"\n[*] Dump saved to:   {report_path}")
    print(f"[*] Backups in:      {backup_dir}")

    # Only Mint runs apt update (Debian stays read-only)
    if family == "mint" and not NO_UPDATE:
        print("\n[*] Running apt update...")
        r = subprocess.run(["apt", "update"], capture_output=True, text=True)
        for line in (r.stdout + r.stderr).splitlines():
            if line.startswith(("Err:", "W:", "E:", "Hit:", "Get:")):
                print("    " + line)
        print(f"[*] apt update exit code: {r.returncode}")

    print("\n[*] APT policy summary:")
    for line in run("apt-cache policy 2>/dev/null | head -15").splitlines():
        print("    " + line)


if __name__ == "__main__":
    main()
