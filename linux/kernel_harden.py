#!/usr/bin/env python3
# ============================================================
# kernel_harden.py
# Author: Dark-Helyx
# Purpose: Harden kernel/network settings via sysctl.
#          Writes the same hardened block to BOTH:
#            - /etc/sysctl.conf          (edited in place, backed up)
#            - /etc/sysctl.d/99-hardened.conf (created/overwritten)
#          - Validates settings live; skips what the kernel rejects
#          - Idempotent: re-running replaces the managed block cleanly
# Run as root: sudo python3 kernel_harden.py
#   Dry run:     sudo python3 kernel_harden.py --dry-run
#   Rollback:    sudo python3 kernel_harden.py --rollback
# ============================================================

import os
import re
import sys
import shutil
import subprocess
import datetime

SYSCTL_CONF = "/etc/sysctl.conf"
DROPIN = "/etc/sysctl.d/99-hardened.conf"

DRY_RUN = "--dry-run" in sys.argv
ROLLBACK = "--rollback" in sys.argv

MARK_BEGIN = "# --- HelyxCyber hardened settings (managed block) ---"
MARK_END = "# --- end HelyxCyber ---"

# ------------------------------------------------- hardened settings
SETTINGS = [
    ("net.ipv4.ip_forward", "0", "no packet forwarding (not a router)"),
    ("net.ipv4.conf.all.accept_redirects", "0", "drop ICMP redirects"),
    ("net.ipv4.conf.default.accept_redirects", "0", "drop ICMP redirects (new ifaces)"),
    ("net.ipv4.conf.all.send_redirects", "0", "don't send redirects"),
    ("net.ipv4.conf.all.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv4.conf.default.accept_source_route", "0", "drop source-routed (new ifaces)"),
    ("net.ipv4.conf.all.rp_filter", "1", "reverse-path filtering (anti-spoof)"),
    ("net.ipv4.conf.default.rp_filter", "1", "reverse-path filtering (new ifaces)"),
    ("net.ipv4.conf.all.log_martians", "1", "log spoofed packets"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", "ignore broadcast pings (smurf)"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1", "ignore bogus ICMP errors"),
    ("net.ipv4.tcp_syncookies", "1", "SYN flood protection"),
    ("net.ipv6.conf.all.accept_redirects", "0", "drop ICMPv6 redirects"),
    ("net.ipv6.conf.default.accept_redirects", "0", "drop ICMPv6 redirects (new ifaces)"),
    ("net.ipv6.conf.all.accept_source_route", "0", "drop IPv6 source routing"),
    ("kernel.kptr_restrict", "2", "hide kernel pointers from all users"),
    ("kernel.dmesg_restrict", "1", "restrict dmesg to root"),
    ("kernel.unprivileged_bpf_disabled", "1", "disable unprivileged BPF"),
    ("kernel.randomize_va_space", "2", "full ASLR"),
    ("kernel.yama.ptrace_scope", "2", "restrict ptrace (admin only)"),
    ("kernel.sysrq", "0", "disable magic SysRq"),
    ("kernel.core_uses_pid", "1", "core dumps named per-pid"),
    ("fs.protected_hardlinks", "1", "restrict hardlink creation"),
    ("fs.protected_symlinks", "1", "restrict symlink following"),
    ("fs.protected_fifos", "2", "restrict FIFO creation in world-writable dirs"),
    ("fs.protected_regular", "2", "restrict file creation in world-writable dirs"),
    ("fs.suid_dumpable", "0", "no core dumps from setuid binaries"),
    ("vm.mmap_min_addr", "65536", "no mmap below 64k (null-deref mitigation)"),
]

# Matches active sysctl lines:  key = value  /  -key = value
ACTIVE_LINE = re.compile(r"^\s*-?([A-Za-z0-9_.\-/]+)\s*=")


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def build_block(accepted):
    """The managed block text, shared by both files."""
    lines = [MARK_BEGIN]
    for name, value, why in accepted:
        lines.append(f"# {why}")
        lines.append(f"{name} = {value}")
    lines.append(MARK_END)
    return "\n".join(lines)


# ------------------------------------------------------------------ sysctl.conf
def edit_sysctl_conf(accepted):
    """
    Idempotently insert/replace the managed block in /etc/sysctl.conf.
    - Existing managed block is replaced in place
    - Any active line setting a key we manage is commented out first,
      so ours is the authoritative value (no duplicate keys)
    - Everything else in the file is preserved byte-for-byte
    """
    try:
        with open(SYSCTL_CONF) as f:
            original = f.readlines()
    except FileNotFoundError:
        original = []

    managed = {name for name, _, _ in accepted}
    out, in_block, replaced = [], False, False

    for line in original:
        stripped = line.strip()

        if stripped == MARK_BEGIN:
            in_block = True
            continue
        if stripped == MARK_END:
            in_block = False
            if not replaced:
                out.append(build_block(accepted) + "\n")
                replaced = True
            continue
        if in_block:
            continue  # drop old managed block contents

        m = ACTIVE_LINE.match(line)
        if m and m.group(1) in managed:
            out.append(f"# (superseded by HelyxCyber) {line}")
            continue

        out.append(line)

    if not replaced:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append("\n" + build_block(accepted) + "\n")

    new_text = "".join(out)

    if DRY_RUN:
        print(f"    [DRY RUN] would rewrite {SYSCTL_CONF} "
              f"({len(original)} -> {len(out)} lines)")
        return

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bak = f"{SYSCTL_CONF}.bak_{ts}"
    if os.path.exists(SYSCTL_CONF):
        shutil.copy2(SYSCTL_CONF, bak)
        print(f"    [+] Backup: {bak}")

    with open(SYSCTL_CONF, "w") as f:
        f.write(new_text)
    os.chmod(SYSCTL_CONF, 0o644)
    print(f"    [+] Updated {SYSCTL_CONF}")


# --------------------------------------------------------------- 99-hardened
def write_dropin(accepted):
    text = (f"# 99-hardened.conf\n"
            f"# Generated by HelyxCyber kernel_harden.py on "
            f"{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"# NOTE: /etc/sysctl.conf is read AFTER *.conf drop-ins on boot,\n"
            f"#       so both files carry identical values on purpose.\n\n"
            f"{build_block(accepted)}\n")

    if DRY_RUN:
        print(f"    [DRY RUN] would write {DROPIN} ({len(accepted)} settings)")
        return

    os.makedirs(os.path.dirname(DROPIN), exist_ok=True)
    if os.path.exists(DROPIN):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(DROPIN, f"{DROPIN}.bak_{ts}")
        print(f"    [+] Existing drop-in backed up: {DROPIN}.bak_{ts}")

    with open(DROPIN, "w") as f:
        f.write(text)
    os.chmod(DROPIN, 0o644)
    print(f"    [+] Wrote {DROPIN}")


# ------------------------------------------------------------------ pipeline
def validate_settings():
    accepted, rejected = [], []
    for name, value, why in SETTINGS:
        code, out = run(f"sysctl -w '{name}={value}'")
        if code == 0:
            accepted.append((name, value, why))
        else:
            rejected.append((name, out.splitlines()[0] if out else "unknown error"))
    return accepted, rejected


def rollback():
    if os.path.exists(DROPIN):
        os.unlink(DROPIN)
        print(f"[+] Removed {DROPIN}")
    # strip the managed block from sysctl.conf
    try:
        with open(SYSCTL_CONF) as f:
            lines = f.readlines()
    except OSError:
        lines = []
    out, in_block, removed = [], False, False
    for line in lines:
        s = line.strip()
        if s == MARK_BEGIN:
            in_block, removed = True, True
            continue
        if s == MARK_END:
            in_block = False
            continue
        if in_block:
            continue
        if s.startswith("# (superseded by HelyxCyber)"):
            out.append(s[len("# (superseded by HelyxCyber) "):] + "\n")
            continue
        out.append(line)
    if removed:
        with open(SYSCTL_CONF, "w") as f:
            f.writelines(out)
        print(f"[+] Managed block removed from {SYSCTL_CONF}")
    run("sysctl --system")
    print("[+] Settings re-applied.")


def main():
    if os.geteuid() != 0:
        print("[!] Not running as root. Use: sudo python3 kernel_harden.py", file=sys.stderr)
        sys.exit(1)

    print("=" * 60)
    print("HelyxCyber Kernel Hardening (sysctl)")
    print("=" * 60)

    if ROLLBACK:
        rollback()
        return

    if DRY_RUN:
        print("[*] DRY RUN - no files will be modified\n")

    print("[*] Validating settings live...")
    accepted, rejected = validate_settings()
    for name, err in rejected:
        print(f"    [-] rejected: {name:<44} {err}")

    print("\n[*] Editing sysctl.conf:")
    edit_sysctl_conf(accepted)

    print("[*] Writing drop-in:")
    write_dropin(accepted)

    if not DRY_RUN:
        print("\n[*] Running sysctl --system...")
        code, out = run("sysctl --system")
        for line in out.splitlines():
            low = line.lower()
            if "cannot stat" in low or "permission" in low or "invalid" in low:
                print(f"    [!] {line}")
        print(f"[*] sysctl --system exit code: {code}")
        os.system("sysctl -p")

   
    print(f"\n[+] Done. {len(accepted)} settings written to {SYSCTL_CONF} and {DROPIN}.")
    print(f"    {len(rejected)} setting(s) skipped (not supported by this kernel).")


if __name__ == "__main__":
    main()
