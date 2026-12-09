#!/usr/bin/env python3
# ============================================================
# netstat_scanner.py
# Author: Dark-Helyx
# Purpose: Identify possible backdoors from the netstat.txt dump
#          created by start.py, then trace each one to its
#          absolute path via /proc so it can be terminated.
# Run as root: sudo python3 netstat_scanner.py
# ============================================================

import os
import re
import sys

BACKDOORS = [
    "vsftpd", "nc", "nc-traditional", "netcat", "ncat", "nmap",
    "apache2", "php", "mysql", "sql", "john", "john-data",
    "john-the-ripper", "hashcat", "mimikatz", "python3", "python",
    "ssh", "sshd", "nginx", "squid", "telnetd", "telnet",
    "rsh", "rlogin", "rexec", "tftpd", "xinetd", "postfix",
    "sendmail", "bash -i", "perl", "ruby",
]

# Longest alternatives first, otherwise "nc" shadows "nc-traditional"
_alt = "|".join(re.escape(w) for w in sorted(set(BACKDOORS), key=len, reverse=True))
PATTERN = re.compile(rf"(?<![\w-])(?:{_alt})(?![\w-])", re.IGNORECASE)

NETSTAT_CANDIDATES = [
    os.path.join(os.path.expanduser("~"), "Desktop", "netstat.txt"),
    "netstat.txt",
]


def find_netstat():
    for path in NETSTAT_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def ipport_pairs(text):
    """Pull 'addr:port' endpoint pairs out of netstat output."""
    pairs = set()
    for line in text.splitlines():
        for tok in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d+|\*:\d+|\[::\]:\d+", line):
            pairs.add(tok)
    return pairs


def proc_table():
    """Map name -> list of (pid, abs_path, cmdline) for live processes."""
    table = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = entry
        base = f"/proc/{pid}"
        try:
            exe = os.readlink(f"{base}/exe")
        except OSError:
            try:
                exe = os.readlink(f"{base}/cwd")
            except OSError:
                exe = ""
        try:
            with open(f"{base}/comm") as f:
                comm = f.read().strip()
        except OSError:
            comm = ""
        try:
            with open(f"{base}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode(errors="replace").strip()
        except OSError:
            cmd = ""

        for name in (comm, os.path.basename(exe)):
            if name:
                table.setdefault(name.lower(), []).append((pid, exe or "(unknown)", cmd))
    return table


def main():
    # --- load dump -------------------------------------------------
    path = find_netstat()
    if not path:
        print("[!] netstat.txt not found (looked on Desktop and in cwd).")
        print("    Run start.py first, or pass the path:")
        print("    sudo python3 backdoor_finder.py /path/to/netstat.txt")
        sys.exit(1)

    print(f"[*] Reading dump: {path}")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"[!] Could not read {path}: {e}")
        sys.exit(1)

    if not text.strip():
        print("[!] netstat.txt is empty - did start.py run as root?")
        sys.exit(1)

    # --- scan ------------------------------------------------------
    found = PATTERN.findall(text)
    unique = sorted({m.lower() for m in found})
    print(f"[*] Total matches: {len(found)} | Unique names: {len(unique)}")
    print(f"[*] Endpoints seen: {len(ipport_pairs(text))}")

    if not found:
        print("[*] No known backdoor names found in the dump.")
        return

    # --- trace to absolute paths ----------------------------------
    table = proc_table()
    report = []

    for name in unique:
        hits = table.get(name, [])
        if hits:
            for pid, exe, cmd in hits:
                report.append((name, pid, exe, cmd))
        else:
            report.append((name, "-", "NOT RUNNING (no /proc match)", "-"))

    print("\n" + "=" * 78)
    print(f"{'NAME':<18} {'PID':<7} {'ABSOLUTE PATH':<32} CMDLINE")
    print("=" * 78)
    for name, pid, exe, cmd in report:
        print(f"{name:<18} {pid:<7} {exe:<32} {cmd[:40]}")

    # --- save ------------------------------------------------------
    out_path = os.path.join(os.path.dirname(os.path.abspath(path)),
                            "backdoor_report.txt")
    try:
        with open(out_path, "w") as out:
            out.write("Possible backdoors traced from netstat.txt\n")
            out.write("=" * 78 + "\n")
            for name, pid, exe, cmd in report:
                out.write(f"{name:<18} {pid:<7} {exe:<32} {cmd}\n")
        print(f"\n[*] Report saved to: {out_path}")
    except OSError as e:
        print(f"[!] Could not write report: {e}")

    print("\n[*] NOTE: sshd, python3 and apache2 are normal listeners on most")
    print("    images. Verify each one against the README's authorized list")
    print("    before killing anything.")


if __name__ == "__main__":
    main()
