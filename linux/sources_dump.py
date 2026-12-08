#!/usr/bin/env python3
# ============================================================
# apt_sources_dump.py
# Author: Dark-Helyx
# Purpose: Auto-detect the OS and fix APT sources.
#   - Debian: dump current config, then REPLACE it with the
#             most recent/correct sources config for that exact
#             Debian release (backup made first).
#   - Mint:   uncomment disabled repo lines, dump, apt update.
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
    "/etc/apt/sources.list.d/*.sources",
]

MINT_SOURCE = "/etc/apt/sources.list.d/official-package-repositories.list"
REPO_LINE = re.compile(r"^\s*#\s*(deb|deb-src)\s+", re.IGNORECASE)

DRY_RUN = "--dry-run" in sys.argv
NO_UPDATE = "--no-update" in sys.argv


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return r.stdout.strip()
    except Exception:
        return ""


def read_os_release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip().strip('"')
    except OSError:
        pass
    return info


def detect_os():
    info = read_os_release()
    ident = info.get("ID", "").lower()
    name = info.get("NAME", "")
    like = info.get("ID_LIKE", "").lower()
    pretty = info.get("PRETTY_NAME", name or "Unknown")

    if "mint" in ident or "mint" in name.lower() or os.path.exists(MINT_SOURCE):
        return "mint", pretty, info
    if "debian" in ident or "debian" in like or "debian" in name.lower():
        return "debian", pretty, info
    if "ubuntu" in ident or "ubuntu" in like:
        return "ubuntu", pretty, info
    return "unknown", pretty, info


# ------------------------------------------------------------
# Debian: current, correct sources for each release
# bookworm+ uses "non-free-firmware"; older uses just non-free.
# deb822 format (one file: /etc/apt/sources.list.d/debian.sources)
# ------------------------------------------------------------
def build_debian_sources(info):
    ver_id = info.get("VERSION_ID", "")
    codename = run("lsb_release -cs 2>/dev/null") or info.get("VERSION_CODENAME", "")

    # Map major version -> codename if lsb_release/os-release didn't give one
    known = {
        "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie",
    }
    if not codename and ver_id.split(".")[0] in known:
        codename = known[ver_id.split(".")[0]]

    # rolling/testing/sid handling
    is_testing = codename in ("trixie", "sid", "testing", "unstable")
    components = "main contrib non-free non-free-firmware"
    older = codename in ("buster",) or ver_id.startswith(("9", "8"))
    if older:
        components = "main contrib non-free"

    if not codename:
        return None, "Could not determine Debian codename - not writing sources."

    if is_testing or codename in ("sid", "unstable"):
        return f"""deb http://deb.debian.org/debian {codename} {components}
deb http://deb.debian.org/debian {codename}-updates {components}
deb http://security.debian.org/debian-security {codename}-security {components}
""", f"generated for {codename} (testing/unstable)"

    # Stable release (bullseye, bookworm, trixie, ...)
    return f"""deb http://deb.debian.org/debian {codename} {components}
deb http://deb.debian.org/debian {codename}-updates {components}
deb http://deb.debian.org/debian-security {codename}-security {components}
""", f"generated for {codename} (stable)"


def replace_debian_sources(files, backup_dir, info):
    print("\n[*] Debian mode: replacing sources with current config")
    new_content, note = build_debian_sources(info)
    if new_content is None:
        print(f"    [!] {note}")
        return

    print(f"    [*] {note}")
    targets = [p for p in files if p == "/etc/apt/sources.list" or p.endswith(".list")]

    if DRY_RUN:
        print("    [DRY RUN] Would write this config to:")
        for t in targets:
            print(f"        {t}")
        print("    --- new content ---")
        for line in new_content.splitlines():
            print(f"        {line}")
        return

    for path in targets:
        shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path) + ".bak"))
        with open(path, "w") as f:
            f.write(new_content)
        print(f"    [+] Replaced {path}")

    # Neutralize any leftover .sources deb822 files so they don't
    # conflict with the freshly written .list (backup first).
    for path in files:
        if path.endswith(".sources"):
            shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path) + ".bak"))
            os.rename(path, path + ".disabled")
            print(f"    [+] Disabled (backed up): {path} -> .disabled")


def uncomment_repo_lines(text):
    out, count = [], 0
    for line in text.splitlines(keepends=True):
        if REPO_LINE.match(line):
            line = re.sub(r"^\s*#\s*", "", line, count=1)
            count += 1
        out.append(line)
    return "".join(out), count


def fix_mint_sources(files, backup_dir):
    print("\n[*] Mint mode: uncommenting disabled repo lines")
    touched = 0
    for path in files:
        if path.endswith(".sources"):
            continue
        original = read_file(path)
        updated, count = uncomment_repo_lines(original)
        if count == 0:
            continue
        print(f"    [+] {path}: re-enabled {count} repo line(s)")
        if DRY_RUN:
            touched += 1
            continue
        shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path) + ".bak"))
        with open(path, "w") as f:
            f.write(updated)
        touched += 1
    if touched == 0:
        print("    [*] No commented-out repo lines found.")


def read_file(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError as e:
        return f"<could not read: {e}>"


def collect_sources():
    files, seen = [], set()
    for pattern in SOURCE_PATHS:
        for path in sorted(glob.glob(pattern)):
            if os.path.isfile(path) and path not in seen:
                seen.add(path)
                files.append(path)
    return files


def main():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Run as root: sudo python3 apt_sources_dump.py")

    family, pretty, info = detect_os()
    print("=" * 60)
    print("HelyxCyber APT Sources Dump / Fix")
    print("=" * 60)
    print(f"[*] Detected OS:  {pretty}")
    print(f"[*] Family:       {family}")
    print(f"[*] Codename:     {run('lsb_release -cs 2>/dev/null') or info.get('VERSION_CODENAME', 'n/a')}")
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

    if family == "debian":
        replace_debian_sources(files, backup_dir, info)
    elif family == "mint":
        fix_mint_sources(files, backup_dir)
    else:
        print(f"\n[*] {family}: dump only, no changes made.")

    # Dump the final state
    report_path = os.path.join(report_dir, f"apt_sources_{family}_{stamp}.txt")
    with open(report_path, "w") as out:
        out.write(f"APT source dump - {pretty}\nFamily: {family}\n")
        out.write(f"Generated: {datetime.now()}\n" + "=" * 70 + "\n\n")
        for path in files:
            out.write(f"--- {path} ---\n{read_file(path)}\n\n")

    print(f"\n[*] Dump saved to:   {report_path}")
    print(f"[*] Backups in:      {backup_dir}")

    if family in ("debian", "mint") and not NO_UPDATE and not DRY_RUN:
        print("\n[*] Running apt update...")
        r = subprocess.run(["apt", "update"], capture_output=True, text=True)
        for line in (r.stdout + r.stderr).splitlines():
            if line.startswith(("Err:", "W:", "E:", "Hit:", "Get:")):
                print("    " + line)
        print(f"[*] apt update exit code: {r.returncode}")


if __name__ == "__main__":
    main()
