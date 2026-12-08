#!/usr/bin/env python3

"""
supplied by DarkHelyx
made with the help of AI

user_audit.py - Audit all users, group memberships, and admins on a Linux system.
Writes the report to the invoking user's Desktop as audit_users.txt.

Run as: sudo python3 user_audit.py
"""

import os
import pwd
import grp
import sys
import datetime

REPORT_NAME = "audit_users.txt"
LOGIN_SHELLS_EXCLUDE = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")


# ---------------------------------------------------------------- output target
def invoking_user():
    """User who invoked sudo (falls back to the effective user)."""
    name = os.environ.get("SUDO_USER")
    if name:
        try:
            pw = pwd.getpwnam(name)
            return pw.pw_name, pw.pw_uid, pw.pw_gid, pw.pw_dir
        except KeyError:
            pass
    pw = pwd.getpwuid(os.geteuid())
    return pw.pw_name, pw.pw_uid, pw.pw_gid, pw.pw_dir


def desktop_dir(home):
    """Resolve Desktop, honouring XDG user-dirs and localized folder names."""
    xdg = os.path.join(home, ".config", "user-dirs.dirs")
    try:
        with open(xdg) as f:
            for line in f:
                line = line.strip()
                if line.startswith("XDG_DESKTOP_DIR="):
                    val = line.split("=", 1)[1].strip().strip('"').replace("$HOME", home)
                    if val and os.path.isdir(val):
                        return val
    except (PermissionError, FileNotFoundError, OSError):
        pass

    for candidate in (os.path.join(home, "Desktop"),
                      os.path.join(home, "Bureau"),
                      os.path.join(home, "Schreibtisch"),
                      home):
        if os.path.isdir(candidate):
            return candidate
    return home


# ------------------------------------------------------------------ collection
def get_all_users():
    return {
        e.pw_name: {"uid": e.pw_uid, "gid": e.pw_gid,
                    "home": e.pw_dir, "shell": e.pw_shell}
        for e in pwd.getpwall()
    }


def get_group_memberships():
    """username -> supplementary groups listed in /etc/group."""
    memberships = {}
    for g in grp.getgrall():
        for member in g.gr_mem:
            memberships.setdefault(member, []).append(g.gr_name)
    return memberships


def get_primary_groups():
    gid_map = {g.gr_gid: g.gr_name for g in grp.getgrall()}
    return gid_map


def get_admins(users):
    """UID 0 accounts, members of sudo/wheel/admin, and explicit sudoers entries."""
    admins = set()
    reasons = {}

    for name, info in users.items():
        if info["uid"] == 0:
            admins.add(name)
            reasons.setdefault(name, []).append("UID 0")

    for gname in ("sudo", "wheel", "admin"):
        try:
            g = grp.getgrnam(gname)
        except KeyError:
            continue
        for m in g.gr_mem:
            admins.add(m)
            reasons.setdefault(m, []).append(f"member of '{gname}'")

    sudoers_files = []
    if os.path.isfile("/etc/sudoers"):
        sudoers_files.append("/etc/sudoers")
    if os.path.isdir("/etc/sudoers.d"):
        sudoers_files += [os.path.join("/etc/sudoers.d", f)
                          for f in sorted(os.listdir("/etc/sudoers.d"))]

    for path in sudoers_files:
        try:
            with open(path) as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if not line or line.lower().startswith(("defaults", "host_alias",
                                                            "user_alias", "cmnd_alias",
                                                            "runas_alias")):
                        continue
                    who = line.split()[0]
                    if who.startswith("%"):
                        try:
                            for m in grp.getgrnam(who[1:]).gr_mem:
                                admins.add(m)
                                reasons.setdefault(m, []).append(f"sudoers {path} (%{who[1:]})")
                        except KeyError:
                            pass
                    elif who:
                        admins.add(who)
                        reasons.setdefault(who, []).append(f"sudoers {path}")
        except (PermissionError, FileNotFoundError, OSError):
            pass

    admins = {a for a in admins if a in users}
    return admins, {a: sorted(set(reasons.get(a, ["sudoers"]))) for a in admins}


def empty_password_users(users):
    """Accounts with a blank password field in /etc/shadow."""
    empty = set()
    try:
        with open("/etc/shadow") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 2 and parts[1] == "" and parts[0] in users:
                    empty.add(parts[0])
    except (PermissionError, FileNotFoundError, OSError):
        pass
    return empty


# ---------------------------------------------------------------------- report
def build_report():
    users = get_all_users()
    memberships = get_group_memberships()
    gid_map = get_primary_groups()
    admins, admin_reasons = get_admins(users)
    empty_pw = empty_password_users(users)

    who, _, _, home = invoking_user()
    lines = []
    add = lines.append

    add("=" * 100)
    add("USER AUDIT REPORT")
    add("=" * 100)
    add(f"Host        : {os.uname().nodename}")
    add(f"Generated   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    add(f"Run by      : {who} (euid {os.geteuid()})")
    add(f"Total users : {len(users)}")
    add("")

    add(f"{'USER':<20} {'UID':<6} {'GID':<6} {'PRIMARY GROUP':<20} {'SHELL':<22} SUPPLEMENTARY GROUPS")
    add("-" * 130)
    for name in sorted(users, key=lambda u: (users[u]["uid"], u)):
        info = users[name]
        primary = gid_map.get(info["gid"], str(info["gid"]))
        supp = ", ".join(sorted(set(memberships.get(name, [])))) or "(none)"
        flag = "  <== ADMIN" if name in admins else ""
        add(f"{name:<20} {info['uid']:<6} {info['gid']:<6} {primary:<20} {info['shell']:<22} {supp}{flag}")

    add("")
    add("=" * 100)
    add(f"ADMIN / SUDO USERS ({len(admins)})")
    add("=" * 100)
    for a in sorted(admins):
        add(f"  {a:<20} shell={users[a]['shell']:<22} reason: {', '.join(admin_reasons[a])}")
    if not admins:
        add("  (none found)")

    add("")
    add("=" * 100)
    add("AUDIT FLAGS")
    add("=" * 100)
    issues = 0
    for name, info in sorted(users.items(), key=lambda kv: kv[1]["uid"]):
        if info["uid"] == 0 and name != "root":
            add(f"  [!] Extra UID 0 account: {name}")
            issues += 1
        if name in empty_pw:
            add(f"  [!] Empty password: {name}")
            issues += 1
        if info["shell"] not in LOGIN_SHELLS_EXCLUDE and info["shell"] != "" and name not in admins:
            add(f"  [i] Interactive login shell, not admin: {name} ({info['shell']})")
    if issues == 0:
        add("  [+] No critical anomalies detected (no extra UID 0 accounts, no empty passwords).")

    add("")
    return "\n".join(lines)


def main():
    if os.geteuid() != 0:
        print("[!] Warning: not running as root; /etc/shadow and sudoers data may be incomplete.",
              file=sys.stderr)

    report = build_report()

    who, uid, gid, home = invoking_user()
    target = os.path.join(desktop_dir(home), REPORT_NAME)

    try:
        with open(target, "w") as f:
            f.write(report + "\n")
        os.chmod(target, 0o644)
        # Hand the file back to the invoking user so it's readable/editable under sudo
        if os.geteuid() == 0:
            try:
                os.chown(target, uid, gid)
            except OSError:
                pass
        print(report)
        print(f"\n[+] Report written to: {target}")
    except OSError as e:
        print(report)
        print(f"\n[!] Could not write {target}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
