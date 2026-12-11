#!/usr/bin/env python3
# ============================================================
# unattended-upgrades_config.py
# Author: Dark-Helyx
# Purpose: Configure unattended-upgrades (automatic security
#          updates) for Debian and Linux Mint images.
#          - Detects distro and correct security origin string
#          - Maps Mint codenames to their base codename (required,
#            since Mint repos mirror Ubuntu's; LMDE mirrors Debian's)
#          - Installs the package if missing
#          - Writes 20auto-upgrades and 50unattended-upgrades
#          - Backs up existing configs, idempotent
#          - Enables unattended-upgrades.service
#          - Verifies with 'unattended-upgrades --dry-run' and
#            FAILS LOUDLY if verification does not pass
#          - SECURITY-ONLY policy: only the security pocket is
#            auto-upgraded (no regular Ubuntu/Debian updates)
# Run as root: sudo python3 unattended-upgrades_config.py
#   Dry run:   sudo python3 unattended-upgrades_config.py --dry-run
# ============================================================

import os
import sys
import shutil
import subprocess
import datetime

DRY_RUN = "--dry-run" in sys.argv

APT_CONF_D = "/etc/apt/apt.conf.d"
AUTO_UPGRADES = os.path.join(APT_CONF_D, "20auto-upgrades")
UNATTENDED = os.path.join(APT_CONF_D, "50unattended-upgrades")

# Keep at most this many timestamped backups per config file
MAX_BACKUPS = 5

MINT_MARKERS = [
    "/etc/apt/sources.list.d/official-package-repositories.list",
    "/etc/linuxmint/info",
]

# Mint release -> base codename (LMDE -> Debian, mainline -> Ubuntu).
# Mint's repos ARE the base distro's repos for security pockets.
MINT_BASE = {
    # Mainline editions -> Ubuntu base
    "tessa": "bionic", "tina": "bionic", "tricia": "bionic",
    "ulyana": "focal", "ulyssa": "focal", "uma": "focal", "una": "focal",
    "vanessa": "jammy", "vera": "jammy", "victoria": "jammy",
    "virginia": "jammy", "wilma": "noble", "willette": "noble",
    "xia": "noble",
    # LMDE editions -> Debian base (note: LMDE os-release has no
    # UBUNTU_CODENAME, so this table is authoritative for LMDE)
    "betsy": "bookworm",   # LMDE 5 is elsie/bullseye; betsy reserved
    "elsie": "bullseye",   # LMDE 5 (Debian 11)
    "faye": "bookworm",    # LMDE 6 (Debian 12)
}


def run(cmd, quiet=False):
    """Run a shell command. Returns (returncode, combined_output)."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def run_checked(cmd, context):
    """Run a command and abort with a clear error if it fails."""
    code, out = run(cmd)
    if code != 0:
        print(f"[!] {context} failed (exit {code}):", file=sys.stderr)
        print(out, file=sys.stderr)
        sys.exit(1)
    return out


def read_os_release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return info


def detect():
    """Return (distro, base_codename, pretty)."""
    info = read_os_release()
    ident = info.get("ID", "").lower()
    pretty = info.get("PRETTY_NAME", "Unknown")

    is_mint = (ident == "linuxmint"
               or "mint" in info.get("NAME", "").lower()
               or any(os.path.exists(m) for m in MINT_MARKERS))

    if is_mint:
        mint_codename = info.get("VERSION_CODENAME", "")
        # Mainline Mint os-release carries UBUNTU_CODENAME (e.g. noble);
        # LMDE does not, so fall back to the mapping table.
        base = info.get("UBUNTU_CODENAME") or MINT_BASE.get(mint_codename, "")
        return "mint", base, pretty

    codename = info.get("VERSION_CODENAME", "")
    # VERSION_CODENAME can be "n/a" on testing/sid; fall back to lsb_release.
    if not codename or codename == "n/a":
        code, out = run("lsb_release -cs 2>/dev/null")
        codename = out if code == 0 and out else ""
    return "debian", codename, pretty


def ensure_package():
    code, out = run("dpkg-query -W -f='${Status}' unattended-upgrades")
    if "install ok installed" not in out:
        print("[*] Installing unattended-upgrades...")
        run_checked(
            "DEBIAN_FRONTEND=noninteractive apt-get install -y "
            "unattended-upgrades update-notifier-common",
            "apt-get install unattended-upgrades",
        )
    else:
        print("[*] unattended-upgrades already installed")


def backup(path):
    if os.path.exists(path):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bak = f"{path}.bak_{ts}"
        shutil.copy2(path, bak)
        os.chmod(bak, 0o600)
        print(f"    [+] Backup: {bak}")
        prune_backups(path)
        return bak
    return None


def prune_backups(path):
    """Keep only the newest MAX_BACKUPS backups of a given config."""
    d = os.path.dirname(path)
    stem = os.path.basename(path) + ".bak_"
    baks = sorted(
        os.path.join(d, f) for f in os.listdir(d) if f.startswith(stem)
    )
    for old in baks[:-MAX_BACKUPS]:
        try:
            os.remove(old)
        except OSError:
            pass


# ------------------------------------------------------------------ configs
def write_auto_upgrades():
    content = """\
// Generated by HelyxCyber unattended-upgrades_config.py
// Enable automatic security updates: 1 = yes, 0 = no
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
"""
    if DRY_RUN:
        print(f"    [DRY RUN] would write {AUTO_UPGRADES}")
        print(content, end="")
        return
    backup(AUTO_UPGRADES)
    with open(AUTO_UPGRADES, "w") as f:
        f.write(content)
    os.chmod(AUTO_UPGRADES, 0o644)
    print(f"    [+] Wrote {AUTO_UPGRADES}")


def security_origins(distro, base):
    """
    Origin patterns matching ONLY the security pocket.

    Debian (bullseye+): security.debian.org serves Suite=<suite>-security
    and Codename=<codename>-security with Label=Debian-Security.
    unattended-upgrades treats the "codename=<base>,label=Debian-Security"
    form specially (it resolves to the -security pocket). The legacy
    "o=Debian,a=<codename>-security" form does NOT match the Suite field
    and has been dead since bullseye.

    Mint mainline: the security pocket lives in Ubuntu's archive with
    Suite=<ubuntu_base>-security / Label=Ubuntu. The plain
    "codename={base},label=Ubuntu" form would match the ENTIRE base
    archive (all regular updates), so it must NOT be used for a
    security-only policy.
    """
    if distro == "mint":
        if base in ("bullseye", "bookworm", "trixie"):
            # LMDE: Debian base
            return [
                f"origin=Debian,codename={base},label=Debian-Security",
            ]
        # Mainline Mint: Ubuntu base security pocket only
        return [
            f"origin=Ubuntu,codename={base}-security,label=Ubuntu",
        ]
    return [
        f"origin=Debian,codename={base},label=Debian-Security",
    ]


def write_unattended(distro, base, pretty):
    origins = "\n".join(f'        "{o}",' for o in security_origins(distro, base))
    content = f"""\
// Generated by HelyxCyber unattended-upgrades_config.py
// Distro detected: {pretty} ({distro}, base codename: {base})
// SECURITY-ONLY policy: only the security pocket is auto-upgraded.

Unattended-Upgrade::Allowed-Origins {{
{origins}
}};

Unattended-Upgrade::Package-Blacklist {{
// e.g. "libc6", "nginx"
}};

// Behavior hardening
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::InstallOnShutdown "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::Remove-New-Unused-Dependencies "false";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
Unattended-Upgrade::Verbose "true";
Unattended-Upgrade::SyslogEnable "true";

// Mail/reporting left off (no mail relay on competition images)
// Unattended-Upgrade::Mail "root";
"""
    if DRY_RUN:
        print(f"    [DRY RUN] would write {UNATTENDED}")
        print(content, end="")
        return
    backup(UNATTENDED)
    with open(UNATTENDED, "w") as f:
        f.write(content)
    os.chmod(UNATTENDED, 0o644)
    print(f"    [+] Wrote {UNATTENDED}")


def verify():
    """
    Verify the effective configuration. Exits non-zero on failure.
    The tail of the debug output contains the authoritative
    "Allowed origins are:" line showing which patterns resolved.
    """
    print("\n[*] Verifying with a dry run...")
    code, out = run("unattended-upgrades --dry-run --debug 2>&1")
    if code != 0:
        print("[!] unattended-upgrades --dry-run FAILED "
              f"(exit {code}) - do NOT consider this host configured.",
              file=sys.stderr)
        print(out[-3000:], file=sys.stderr)
        sys.exit(1)

    lines = out.strip().splitlines()
    tail = "\n".join(lines[-15:]) if lines else "(no output)"
    print(tail)
    for line in lines:
        if "Allowed origins" in line:
            print(f"    [+] {line.strip()}")

    print("[*] Checking systemd units...")
    code, out = run(
        "systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer "
        "unattended-upgrades.service 2>&1"
    )
    for name, status in zip(
        ["apt-daily.timer", "apt-daily-upgrade.timer",
         "unattended-upgrades.service"],
        out.splitlines(),
    ):
        print(f"    {name}: {status}")
    if "enabled" not in out:
        print("[!] Timer/service not fully enabled.", file=sys.stderr)
        sys.exit(1)


def main():
    if os.geteuid() != 0:
        print("[!] Not running as root. Use: "
              "sudo python3 unattended-upgrades_config.py", file=sys.stderr)
        sys.exit(1)

    distro, base, pretty = detect()
    print("=" * 60)
    print("HelyxCyber Unattended-Upgrades Configuration")
    print("=" * 60)
    print(f"[*] Detected: {pretty}")
    print(f"[*] Distro:   {distro}")
    print(f"[*] Base codename for repos: {base or 'UNKNOWN'}")
    if not base:
        print("[!] Could not determine codename - cannot configure safely.",
              file=sys.stderr)
        sys.exit(1)

    if not DRY_RUN:
        ensure_package()

    print("[*] Writing configs:")
    write_auto_upgrades()
    write_unattended(distro, base, pretty)

    if not DRY_RUN:
        verify()
        print("[*] Enabling unattended-upgrades.service...")
        run("systemctl enable --now unattended-upgrades.service 2>/dev/null")

    print("\n[+] Done. Security updates apply automatically via "
          "apt-daily-upgrade.timer (daily).")


if __name__ == "__main__":
    main()
