#!/usr/bin/env python3
# ============================================================
# firewall_setup.py
# Author: Dark-Helyx
# Purpose: Configure a basic firewall for CyberPatriot Linux images.
#          Uses UFW if available, falls back to firewalld, then iptables.
# Run as root: sudo python3 firewall_setup.py
# ============================================================

import subprocess
import shutil
import sys

ALLOWED_PORTS = ["22/tcp", "80/tcp", "443/tcp"]   # edit per your image's needs


def run(cmd):
    """Run a command, return (ok, output)."""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.returncode == 0, result.stdout.strip() + result.stderr.strip()
    except Exception as e:
        return False, str(e)


def is_root():
    if hasattr(os := __import__("os"), "geteuid") and os.geteuid() != 0:
        print("[!] This script must be run as root (sudo).")
        sys.exit(1)


def setup_ufw():
    print("[*] Configuring UFW...")
    run("ufw --force reset")                       # start clean
    run("ufw default deny incoming")               # deny all incoming by default
    run("ufw default allow outgoing")
    for port in ALLOWED_PORTS:
        ok, out = run(f"ufw allow {port}")
        print(f"    [+] Allow {port}: {'ok' if ok else out}")
    # Rate-limit SSH (blocks brute force)
    run("ufw limit 22/tcp")
    ok, out = run("ufw --force enable")
    print(f"[*] UFW enabled: {out}")


def setup_firewalld():
    print("[*] Configuring firewalld...")
    run("systemctl enable --now firewalld")
    run("firewall-cmd --set-default-zone=drop")    # deny everything by default
    run("firewall-cmd --permanent --add-service=ssh")
    for port in ALLOWED_PORTS:
        if "22/" not in port:
            run(f"firewall-cmd --permanent --add-port={port}")
    run("firewall-cmd --reload")
    print("[*] firewalld configured (default zone: drop, ssh + allowed ports open).")


def setup_iptables():
    print("[*] Configuring iptables (no UFW/firewalld found)...")
    cmds = [
        "iptables -F",
        "iptables -P INPUT DROP",                  # default deny incoming
        "iptables -P FORWARD DROP",
        "iptables -P OUTPUT ACCEPT",
        "iptables -A INPUT -i lo -j ACCEPT",       # allow loopback
        "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m limit --limit 15/min -j ACCEPT",  # SSH rate-limit
    ]
    for port in ALLOWED_PORTS:
        portnum = port.split("/")[0]
        if portnum != "22":
            cmds.append(f"iptables -A INPUT -p tcp --dport {portnum} -j ACCEPT")
    for c in cmds:
        ok, out = run(c)
        if not ok:
            print(f"    [!] {c} -> {out}")
    # Persist rules across reboot
    if shutil.which("netfilter-persistent"):
        run("netfilter-persistent save")
    elif shutil.which("iptables-save"):
        run("iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/iptables.rules")
    print("[*] iptables rules applied.")


def main():
    is_root()
    print("=" * 50)
    print("HelyxCyber Firewall Setup")
    print("=" * 50)

    if shutil.which("ufw"):
        setup_ufw()
    elif shutil.which("firewall-cmd"):
        setup_firewalld()
    else:
        setup_iptables()

    print("[*] Done. Test SSH still works before closing this session!")


if __name__ == "__main__":
    main()
