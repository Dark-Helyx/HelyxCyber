#!/usr/bin/env python3
# ============================================================
# package_updater.py
# Author: Dark-Helyx
# Purpose: Interactively update specific packages chosen by the
#          user (not the whole system). Lists everything that can
#          be upgraded with a numbered menu, so you can type a
#          package name OR the menu number to update it.
# Works on: Debian, Linux Mint, Ubuntu (apt-based)
# Run as root: sudo python3 package_updater.py
#   List only:   sudo python3 package_updater.py --list
# ============================================================

import os
import re
import sys
import shlex
import subprocess

LIST_ONLY = "--list" in sys.argv

VALID_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.+~-]*$")


def run(cmd):
    try:
        r = subprocess.run(shlex.split(cmd), capture_output=True, text=True)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def require_root():
    if os.geteuid() != 0:
        print("[!] Not running as root. Use: sudo python3 package_updater.py", file=sys.stderr)
        sys.exit(1)


def apt_list_upgradable():
    """Return sorted list of (name, installed, candidate).
    Uses apt list --upgradable (needs apt-get update run first)."""
    code, out = run("apt list --upgradable 2>/dev/null")
    pkgs = []
    for line in out.splitlines()[1:]:          # skip the 'Listing...' header
        if "/" not in line:
            continue
        # format: name/repo,repo version arch [upgradable from: old]
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("/")[0]
        version = parts[1]
        old = None
        m = re.search(r"upgradable from: (.+?)\]?$", line)
        if m:
            old = m.group(1).strip()
        pkgs.append((name, old or "(unknown)", version))
    # dedupe by name, keep first
    seen = set()
    result = []
    for name, old, new in pkgs:
        if name not in seen:
            seen.add(name)
            result.append((name, old, new))
    return sorted(result)


def apt_policy(name):
    code, out = run(f"apt-cache policy {name}")
    installed, candidate, exists = None, None, False
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Installed:"):
            v = line.split(":", 1)[1].strip()
            if v != "(none)":
                installed = v
                exists = True
        elif line.startswith("Candidate:"):
            v = line.split(":", 1)[1].strip()
            if v != "(none)":
                candidate = v
                exists = True
    return installed, candidate, exists


def confirm(prompt):
    try:
        ans = input(f"{prompt} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return ans in ("y", "yes")


def show_menu(pkgs):
    """Print the numbered list. Returns True if anything shown."""
    if not pkgs:
        print("[*] Everything is already up to date - nothing to upgrade.")
        return False
    print(f"\n{'#':<5} {'PACKAGE':<36} {'INSTALLED':<22} -> CANDIDATE")
    print("-" * 90)
    for i, (name, old, new) in enumerate(pkgs, 1):
        print(f"{i:<5} {name:<36} {old:<22} -> {new}")
    print(f"\n[*] {len(pkgs)} package(s) upgradable. Type a package NAME,")
    print("    menu NUMBERS (e.g. '3 7 12'), ranges ('5-10'), or 'all'.")
    return True


def resolve_selection(raw, pkgs):
    """Turn user input (names, numbers, ranges, 'all') into package list."""
    names_by_num = {str(i): name for i, (name, _, _) in enumerate(pkgs, 1)}
    chosen, invalid = [], []

    tokens = [t.strip().lower() for t in re.split(r"[,\s]+", raw) if t.strip()]

    if tokens == ["all"]:
        return [n for n, _, _ in pkgs], []

    # expand ranges like 5-10
    expanded = []
    for t in tokens:
        m = re.match(r"^(\d+)-(\d+)$", t)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            if lo <= hi:
                expanded += [str(i) for i in range(lo, hi + 1)]
            else:
                invalid.append(t)
        else:
            expanded.append(t)

    for t in expanded:
        if t in names_by_num:
            chosen.append(names_by_num[t])
        elif VALID_NAME.match(t) and t in {n for n, _, _ in pkgs}:
            chosen.append(t)
        else:
            invalid.append(t)

    return list(dict.fromkeys(chosen)), invalid   # dedupe, keep order


def main():
    require_root()

    print("=" * 60)
    print("HelyxCyber Package Updater")
    print("=" * 60)

    print("[*] Refreshing package index (apt-get update)...")
    code, out = run("apt-get update")
    for line in out.splitlines():
        if line.startswith(("Err:", "W:", "E:")):
            print("    " + line)

    pkgs = apt_list_upgradable()
    if not show_menu(pkgs):
        return
    if LIST_ONLY:
        print("\n[*] --list mode: no changes made.")
        return

    while True:
        try:
            raw = input("\nPackages/numbers> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not raw or raw.lower() in ("q", "quit", "exit"):
            print("[*] Bye.")
            return

        chosen, invalid = resolve_selection(raw, pkgs)
        for t in invalid:
            print(f"    [!] Not in the upgradable list, skipped: {t}")
        if not chosen:
            continue

        print(f"\n[*] Selected {len(chosen)} package(s): {', '.join(chosen)}")
        if not confirm("Upgrade these now?"):
            print("[*] Cancelled.")
            continue

        cmd = ("DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "
               + " ".join(chosen))
        print(f"[*] Running: {cmd}")
        code, out = run(cmd)
        for line in out.splitlines():
            if line.startswith(("Setting up", "Unpacking", "E:", "W:")):
                print("    " + line)
        print(f"[*] apt exit code: {code}")

        # rebuild the menu with what's left
        pkgs = apt_list_upgradable()
        if not show_menu(pkgs):
            return
        print("[*] Enter more selections or 'q' to quit.")


if __name__ == "__main__":
    main()
