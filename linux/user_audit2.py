#!/usr/bin/env python3
# ============================================================
# user_audit.py
# Author: Dark-Helyx
# Purpose: Audit all users, group memberships, and admins on a
#          Linux system. Validates local users against the
#          authorized lists read from user_check.txt, which must
#          contain the README's user section in this format:
#
#              Authorized Administrators:
#              eleven (you)
#              	password: ...
#              mwheeler
#              	password: ...
#
#              Authorized Users:
#              jhopper
#              ...
#
#          Writes the report to the invoking user's Desktop as
#          audit_users.txt.
# Run as root: sudo python3 user_audit.py
#   user_check.txt lives next to the script or on the Desktop.
# ============================================================

import os
import pwd
import grp
import re
import sys
import datetime

REPORT_NAME = "audit_users.txt"

AUTH_FILE_CANDIDATES = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "user_check.txt"),
    os.path.join(os.path.expanduser("~"), "Desktop", "user_check.txt"),
    "user_check.txt",
]

# Words that mark a token as prose, not a username
NOISE_WORDS = {
    "username", "user", "users", "name", "names", "account", "accounts",
    "authorized", "administrator", "administrators", "admin", "admins",
    "password", "group", "groups", "sudo", "all", "and", "or", "none",
    "the", "following", "local", "must", "only", "login", "standard",
    "new", "other", "removed", "delete", "add", "change", "notes", "you",
}

# Well-known system accounts - never flagged as unauthorized
SYSTEM_ACCOUNTS = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp",
    "mail", "news", "uucp", "proxy", "www-data", "backup", "list",
    "irc", "gnats", "nobody", "systemd-network", "systemd-resolve",
    "systemd-timesync", "messagebus", "sshd", "syslog", "uuidd",
    "usbmux", "avahi", "avahi-autoipd", "cups-pk-helper", "colord",
    "rtkit", "pulse", "speech-dispatcher", "saned", "nm-openconnect",
    "nm-openvpn", "dnsmasq", "geoclue", "lightdm", "systemd-coredump",
    "tcpdump", "pollinate", "fwupd-refresh", "lxd", "tss", "_apt",
}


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


# ------------------------------------------------------------------ authorized list
def find_auth_file():
    for path in AUTH_FILE_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def looks_like_username(tok):
    """POSIX username heuristic: 1-32 chars, starts alnum,
    only [a-zA-Z0-9._-]."""
    if not (1 <= len(tok) <= 32):
        return False
    return bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", tok))


def parse_authorized_users(path):
    """
    Parse the README user section from user_check.txt.

    Expected layout:

        Authorized Administrators:
        eleven (you)
        	password: ...
        mwheeler
        	password: ...
        (blank line)
        Authorized Users:
        jhopper

    Returns (admins:set, users:set). Section headings switch the
    current bucket; 'password: ...' lines are skipped entirely;
    '(you)' annotations are stripped. Tolerant of blank lines.
    Falls back to generic token parsing before the first heading.
    """
    admins, users = set(), set()
    section = None          # "admins" | "users" | None

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = f.read().splitlines()
    except OSError as e:
        print(f"[!] Could not read {path}: {e}", file=sys.stderr)
        return admins, users

    ADMIN_HEAD = re.compile(r"^\s*authorized\s+(administrators?|admins?)\s*:?\s*$",
                            re.IGNORECASE)
    USER_HEAD = re.compile(r"^\s*authorized\s+users?\s*:?\s*$", re.IGNORECASE)
    PASSWORD_LINE = re.compile(r"^\s*password\s*:", re.IGNORECASE)

    for raw in raw_lines:
        line = raw.rstrip()
        if not line.strip():
            continue

        if ADMIN_HEAD.match(line):
            section = "admins"
            continue
        if USER_HEAD.match(line):
            section = "users"
            continue
        if PASSWORD_LINE.match(line):
            continue          # the password line under an admin entry
        if section is None:
            # Before any heading: prose/headers - parse generic tokens
            for tok in re.split(r"[,\s]+", line.strip()):
                if looks_like_username(tok) and tok.lower() not in NOISE_WORDS:
                    users.add(tok.lower())
            continue

        # Entry line: strip '(you)', bullets, numbering, trailing colons
        entry = re.sub(r"\(.*?\)", "", line)
        entry = re.sub(r"^[\|\-\*\+>#\s]+", "", entry).strip()
        entry = re.sub(r"^\d+[\.\)]\s*", "", entry).strip()
        entry = entry.strip(":-").strip()
        if not entry or set(entry) <= set("-=|_ "):
            continue

        for tok in re.split(r"[,\s]+", entry):
            tok = tok.strip().strip("|*`_").strip()
            if not tok or not looks_like_username(tok):
                continue
            low = tok.lower()
            if low in NOISE_WORDS:
                continue
            if section == "admins":
                admins.add(low)
            else:
                users.add(low)

    if not admins and not users:
        print("[!] No entries parsed from user_check.txt - check the format.",
              file=sys.stderr)
    return admins, users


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
    return admins, {a: sorted(set(reasons.get(a, ["sudoers"]))) for a in admins}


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
def build_report(auth_file=None, authorized=None, auth_admins=None):
    users = get_all_users()
    memberships = get_group_memberships()
    gid_map = get_primary_groups()
    admins, admin_reasons = get_admins(users)
    empty_pw, stale_shadow = shadow_status(users)

    # ---- authorized-user validation ----
    # Local accounts to check: everything except well-known system accounts
    checkable = {n: i for n, i in users.items() if n not in SYSTEM_ACCOUNTS}

    if authorized:
        local_names = set(checkable)
        unauthorized = sorted(local_names - authorized)
        missing_from_box = sorted(authorized - local_names - {"root"})
        admin_names = {a for a in admins if a in checkable}
        unauthorized_admins = sorted(admin_names & unauthorized)

        # Authorized admins vs sudo reality (both directions)
        if auth_admins is not None:
            sudo_not_authorized = sorted(admin_names - authorized)
            authorized_admin_no_sudo = sorted(
                a for a in auth_admins if a in checkable and a not in admin_names)
        else:
            sudo_not_authorized, authorized_admin_no_sudo = [], []
    else:
        unauthorized, missing_from_box, unauthorized_admins = [], [], []
        sudo_not_authorized, authorized_admin_no_sudo = [], []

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
    if auth_file and authorized:
        add(f"Authorized  : {len(authorized)} user(s) from {auth_file} "
            f"({len(auth_admins)} admin, {len(authorized) - len(auth_admins)} user)")
    else:
        add("Authorized  : (user_check.txt NOT FOUND or empty - validation skipped)")
    add("")

    add(f"{'USER':<20} {'UID':<6} {'GID':<6} {'PRIMARY GROUP':<20} {'SHELL':<22} SUPPLEMENTARY GROUPS")
    add("-" * 130)
    for name in sorted(users, key=lambda u: (users[u]["uid"], u)):
        info = users[name]
        primary = gid_map.get(info["gid"], str(info["gid"]))
        supp = ", ".join(sorted(set(memberships.get(name, [])))) or "(none)"
        flags = []
        if name in admins:
            flags.append("ADMIN")
        if authorized and name in unauthorized:
            flags.append("UNAUTHORIZED")
        elif authorized and name in checkable:
            flags.append("OK")
        flag = "  <== " + ",".join(flags) if flags else ""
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
    add("AUTHORIZED USER CHECK")
    add("=" * 100)
    if not authorized:
        add("  [!] user_check.txt not found or empty - authorized-user validation was skipped.")
        add("      Paste the README's user section into user_check.txt (next to")
        add("      this script or on the Desktop) and re-run.")
    else:
        if unauthorized:
            for n in unauthorized:
                add(f"  [!] NOT on authorized list: {n}"
                    + ("  <== ALSO HAS SUDO/ADMIN" if n in unauthorized_admins else ""))
        else:
            add("  [+] No unauthorized local accounts found.")
        if missing_from_box:
            add(f"  [i] On authorized list but no local account: {', '.join(missing_from_box)}")
        if sudo_not_authorized:
            for n in sudo_not_authorized:
                add(f"  [!] Has sudo/admin but NOT on authorized admin list: {n}")
        if authorized_admin_no_sudo:
            for n in authorized_admin_no_sudo:
                add(f"  [i] Listed as authorized admin but has no sudo on this box: {n}")
        if not unauthorized and not missing_from_box and not sudo_not_authorized \
                and not authorized_admin_no_sudo:
            add("  [+] All local accounts match the authorized lists exactly.")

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

    auth_file = find_auth_file()
    auth_admins, auth_users = set(), set()
    authorized = None
    if auth_file:
        auth_admins, auth_users = parse_authorized_users(auth_file)
        authorized = auth_admins | auth_users
        print(f"[*] Authorized list loaded from: {auth_file}")
        print(f"    {len(auth_admins)} admin(s): {', '.join(sorted(auth_admins))}")
        print(f"    {len(auth_users)} user(s):  {', '.join(sorted(auth_users))}")
        if not authorized:
            print("[!] Nothing parsed from user_check.txt - check its contents.",
                  file=sys.stderr)

    report = build_report(auth_file, authorized, auth_admins)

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
