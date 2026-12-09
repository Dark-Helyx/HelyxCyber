#!/usr/bin/env python3
# ============================================================
# user_audit.py
# Author: Dark-Helyx
# Purpose: Audit all users, group memberships, and admins on a
#          Linux system. Writes the report to the invoking
#          user's Desktop as audit_users.txt.
# Run as root: sudo python3 user_audit.py
# ============================================================

import os
import pwd
import grp
import sys
import datetime

REPORT_NAME = "audit_users.txt"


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
    except OSError:
        pass

    for candidate in (os.path.join(home, "Desktop"),
                      os.path.join(home, "Bureau"),
                      os.path.join(home, "Schreibtisch"),
                      home):
        if os.path.isdir(candidate):
            return candidate
    return home


# ------------------------------------------------------------------ collection
def is_login_shell(shell):
    """True if the shell can actually log a user in. Matches by basename so
    /usr/sbin/nologin, /usr/bin/nologin, /sbin/nologin etc. are all covered."""
    base = os.path.basename(shell or "").lower()
    return base not in ("nologin", "false")


def get_all_users():
    return {
        e.pw_name: {"uid": e.pw_uid, "gid": e.pw_gid,
                    "home": e.pw_dir, "shell": e.pw_shell}
        for e in pwd.getpwall()
    }


def get_group_memberships():
    """username -> supplementary groups listed in /etc/group."""
    memberships = {}
    try:
        for g in grp.getgrall():
            for member in g.gr_mem:
                memberships.setdefault(member, []).append(g.gr_name)
    except KeyError:
        # malformed /etc/group (possible on sabotaged images) - report what we can
        pass
    return memberships


def get_primary_groups():
    return {g.gr_gid: g.gr_name for g in grp.getgrall()}


def read_sudoers_files():
    paths = []
    if os.path.isfile("/etc/sudoers"):
        paths.append("/etc/sudoers")
    if os.path.isdir("/etc/sudoers.d"):
        paths += [os.path.join("/etc/sudoers.d", f)
                  for f in sorted(os.listdir("/etc/sudoers.d"))
                  if f.endswith((".conf",)) or "." not in f]   # sudo ignores dotfiles/tilde files
    return paths


def parse_sudoers_entries(path):
    """Yield logical sudoers entries, joining backslash continuation lines."""
    try:
        with open(path) as f:
            logical, buf = [], ""
            for raw in f:
                line = raw.rstrip("\n")
                if line.rstrip().endswith("\\"):
                    buf += line.rstrip()[:-1] + " "
                    continue
                buf += line
                logical.append(buf)
                buf = ""
            if buf:
                logical.append(buf)
    except OSError:
        return

    SKIP_PREFIXES = ("defaults", "host_alias", "user_alias", "cmnd_alias", "runas_alias")
    aliases = {}
    for line in logical:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("user_alias"):
            # Remember alias definitions: User_Alias ADMINS = bob, alice
            parts = line.split("=", 1)
            if len(parts) == 2:
                name = parts[0].split()[1].upper()
                members = [m.strip().lstrip("%+").upper()
                           for m in parts[1].split(",")]
                aliases[name] = members
            continue
        if any(low.startswith(p) for p in SKIP_PREFIXES):
            continue
        yield line, aliases


def get_admins(users):
    """UID 0 accounts, members of sudo/wheel/admin, and explicit sudoers entries."""
    admins, reasons = set(), {}

    def mark(name, reason):
        admins.add(name)
        reasons.setdefault(name, []).append(reason)

    for name, info in users.items():
        if info["uid"] == 0:
            mark(name, "UID 0")

    for gname in ("sudo", "wheel", "admin"):
        try:
            g = grp.getgrnam(gname)
        except KeyError:
            continue
        for m in g.gr_mem:
            mark(m, f"member of '{gname}'")

    for path in read_sudoers_files():
        for line, aliases in parse_sudoers_entries(path):
            who = line.split()[0]
            if who.startswith("%"):
                try:
                    for m in grp.getgrnam(who[1:]).gr_mem:
                        mark(m, f"sudoers {path} (%{who[1:]})")
                except KeyError:
                    pass
            elif who.startswith("+"):
                continue  # netgroups: can't resolve locally
            elif who.upper() in aliases:
                # User_Alias used in a rule - expand to real members
                for m in aliases[who.upper()]:
                    mark(m, f"sudoers {path} (alias {who})")
            elif who and who != "ALL":
                mark(who, f"sudoers {path}")

    admins = {a for a in admins if a in users}
    return admins, {a: sorted(set(reasons.get(a, []))) for a in admins}


def shadow_status(users):
    """Return (empty_password_set, stale_shadow_set) from /etc/shadow."""
    empty, stale = set(), set()
    try:
        with open("/etc/shadow") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) < 2:
                    continue
                if parts[0] not in users:
                    if parts[0]:
                        stale.add(parts[0])
                    continue
                if parts[1] == "":
                    empty.add(parts[0])
    except OSError:
        pass
    return empty, stale


# ---------------------------------------------------------------------- report
def build_report():
    users = get_all_users()
    memberships = get_group_memberships()
    gid_map = get_primary_groups()
    admins, admin_reasons = get_admins(users)
    empty_pw, stale_shadow = shadow_status(users)

    # duplicate UID detection (any UID shared by 2+ usernames)
    uid_map = {}
    for name, info in users.items():
        uid_map.setdefault(info["uid"], []).append(name)
    dup_uids = {u: n for u, n in uid_map.items() if len(n) > 1}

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
        if is_login_shell(info["shell"]) and name not in admins and info["uid"] >= 1000:
            add(f"  [i] Interactive login shell, not admin: {name} ({info['shell']})")
    for uid, names in sorted(dup_uids.items()):
        if uid != 0:
            add(f"  [!] Duplicate UID {uid}: {', '.join(sorted(names))}")
            issues += 1
    for name in sorted(stale_shadow):
        add(f"  [!] Shadow entry without passwd account: {name}")
        issues += 1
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
        if os.geteuid() == 0:
            try:
                os.chown(target, uid, gid)
            except OSError:
                pass
        os.chmod(target, 0o600)  # contains security-sensitive findings
        print(report)
        print(f"\n[+] Report written to: {target}")
    except OSError as e:
        print(report)
        print(f"\n[!] Could not write {target}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
