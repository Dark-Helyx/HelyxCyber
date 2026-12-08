#!/usr/bin/env python3
"""
supplied by DarkHelyx
made with the help of AI

harden_auth.py - Deploy preconfigured password policy settings to
/etc/security/pwquality.conf and /etc/login.defs.

- Backs up each target file with a timestamp before touching it
- Writes atomically (temp file + os.replace) so a crash can't leave a broken file
- Sanity-checks pwquality.conf syntax after writing (rolls back on failure)
- Warns if not root

Run as: sudo python3 harden_auth.py
"""

import os
import sys
import pwd          # BUGFIX: was used but never imported
import shutil
import tempfile
import datetime

# --------------------------------------------------------------- your config
PWQUALITY_CONF = """\
# Configuration for systemwide password quality limits
# Hardened configuration — see pwquality.conf(5)

#
# Number of characters in the new password that must not be present in the
# old password.
difok = 5
#
# Minimum acceptable size for the new password (plus one if
# credits are not disabled which is the default).
# Cannot be set to lower value than 6.
minlen = 16
#
# The maximum credit for having digits in the new password. If less than 0
# it is the minimum number of digits in the new password.
dcredit = -1
#
# The maximum credit for having uppercase characters in the new password.
# If less than 0 it is the minimum number of uppercase characters in the
# new password.
ucredit = -1
#
# The maximum credit for having lowercase characters in the new password.
# If less than 0 it is the minimum number of lowercase characters in the
# new password.
lcredit = -1
#
# The maximum credit for having other characters in the new password.
# If less than 0 it is the minimum number of other characters in the
# new password.
ocredit = -1
#
# The minimum number of required classes of characters for the new
# password (digits, uppercase, lowercase, others).
minclass = 4
#
# The maximum number of allowed consecutive same characters in the new password.
# The check is disabled if the value is 0.
maxrepeat = 3
#
# The maximum number of allowed consecutive characters of the same class in the
# new password.
# The check is disabled if the value is 0.
maxclassrepeat = 3
#
# Whether to check for the words from the passwd entry GECOS string of the user.
# The check is enabled if the value is not 0.
gecoscheck = 1
#
# Whether to check for the words from the cracklib dictionary.
# The check is enabled if the value is not 0.
dictcheck = 1
#
# Whether to check if it contains the user name in some form.
# The check is enabled if the value is not 0.
usercheck = 1
#
# Length of substrings from the username to check for in the password.
# The check is enabled if the value is greater than 0 and usercheck is enabled.
usersubstr = 3
#
# Whether the check is enforced by the PAM module and possibly other
# applications. The new password is rejected if it fails the check
# and the value is not 0.
enforcing = 1
#
# Path to the cracklib dictionaries. Default is to use the cracklib default.
# dictpath =
#
# External words (one per line) that are additionally checked against,
# e.g. company name, product names, common internal terms.
# badwords = /etc/security/pwquality_badwords
#
# Prompt user at most N times before returning with error. The default is 1.
retry = 3
#
# Enforces pwquality checks on the root user password.
# Enabled if the option is present.
enforce_for_root
#
# Skip testing the password quality for users that are not present in the
# /etc/passwd file.
# Enabled if the option is present.
# local_users_only
"""

LOGIN_DEFS = """\
# /etc/login.defs - hardened configuration — see login.defs(5)

MAIL_DIR        /var/mail
#MAIL_FILE      .mail

FAILLOG_ENAB		yes

# Unknown usernames may become world-readable in failure logs — keep disabled
LOG_UNKFAIL_ENAB	no

# Successful login logging: keep yes only if /var/log/faillog perms are checked (0600 root:root)
LOG_OK_LOGINS		yes

SYSLOG_SU_ENAB		yes
SYSLOG_SG_ENAB		yes

#SULOG_FILE	/var/log/sulog
#TTYTYPE_FILE	/etc/ttytype

FTMP_FILE	/var/log/btmp

SU_NAME		su

HUSHLOGIN_FILE	.hushlogin
#HUSHLOGIN_FILE	/etc/hushlogins

ENV_SUPATH	PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH	PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games

TTYGROUP	tty
TTYPERM		0600

ERASECHAR	0177
KILLCHAR	025
UMASK		027

HOME_MODE	0750

PASS_MAX_DAYS	90
PASS_MIN_DAYS	1
PASS_WARN_AGE	7

UID_MIN			 1000
UID_MAX			60000
# HARDENED: explicit system UID range to avoid overlap with regular users
SYS_UID_MIN		  100
SYS_UID_MAX		  999

GID_MIN			 1000
GID_MAX			60000
# HARDENED: explicit system GID range
SYS_GID_MIN		  100
SYS_GID_MAX		  999

LOGIN_RETRIES		3
LOGIN_TIMEOUT		60

# HARDENED: fully restrict GECOS field edits by regular users
CHFN_RESTRICT		frwh

DEFAULT_HOME	no

#USERDEL_CMD	/usr/sbin/userdel_local

USERGROUPS_ENAB yes

# FAKE_SHELL /bin/fakeshell

#CONSOLE	/etc/consoles
#CONSOLE_GROUPS		floppy:audio:cdrom

#MD5_CRYPT_ENAB	no

ENCRYPT_METHOD SHA512

SHA_CRYPT_MIN_ROUNDS 15000
# HARDENED: pin max = min for deterministic cost (must also update hashes on next change)
SHA_CRYPT_MAX_ROUNDS 15000

################# OBSOLETED BY PAM ###############

#MOTD_FILE
#DIALUPS_CHECK_ENAB
LASTLOG_ENAB yes
#MAIL_CHECK_ENAB
#OBSCURE_CHECKS_ENAB
#PORTTIME_CHECKS_ENAB
#SU_WHEEL_ONLY
#CRACKLIB_DICTPATH
#PASS_CHANGE_TRIES
#PASS_ALWAYS_WARN
#ENVIRON_FILE
#NOLOGINS_FILE
#ISSUE_FILE
PASS_MIN_LEN 16
#PASS_MAX_LEN
#ULIMIT
#ENV_HZ
CHFN_AUTH yes
CHSH_AUTH yes
#FAIL_DELAY

################# OBSOLETED #######################

# CLOSE_SESSIONS
# LOGIN_STRING
# NO_PASSWORD_CONSOLE
# QMAIL_DIR
"""  # BUGFIX: the closing triple-quote was missing — everything after this
     # was being parsed as part of the string (syntax error)

# ------------------------------------------------------------------ targets
TARGETS = [
    ("/etc/security/pwquality.conf", PWQUALITY_CONF),
    ("/etc/login.defs", LOGIN_DEFS),
]


def invoking_user():
    name = os.environ.get("SUDO_USER") or pwd.getpwuid(os.geteuid()).pw_name
    try:
        pw = pwd.getpwnam(name)
        return pw.pw_name, pw.pw_uid, pw.pw_gid
    except KeyError:
        pw = pwd.getpwuid(os.geteuid())
        return pw.pw_name, pw.pw_uid, pw.pw_gid


def backup(path):
    """Timestamped backup; keeps the original file's permissions."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bak = f"{path}.bak_{ts}"
    shutil.copy2(path, bak)
    os.chmod(bak, 0o600)
    return bak


def atomic_write(path, content, uid=0, gid=0, mode=0o644):
    """Write to a temp file in the same dir, fsync, then rename into place."""
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".harden_", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.chown(tmp, uid, gid)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def sanity_check(path):
    """
    Best-effort validation for pwquality.conf:
      every non-comment line must be either 'key = value' or a bare flag
      (e.g. enforce_for_root). Returns True/False/None (None = can't check).
    """
    if "pwquality" not in path:
        return None
    with open(path) as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                if not k.strip() or not v.strip():
                    return False
            else:
                # bare flag line (e.g. enforce_for_root): single token, no '='
                if len(line.split()) != 1:
                    return False
    return True


def main():
    if os.geteuid() != 0:
        print("[!] Not running as root - writes to /etc will fail. Use: sudo python3 harden_auth.py",
              file=sys.stderr)
        sys.exit(1)

    who, uid, gid = invoking_user()

    results = []
    for path, template in TARGETS:
        try:
            bak = backup(path) if os.path.exists(path) else None
            atomic_write(path, template, uid=0, gid=0)
            check = sanity_check(path)
            if check is False:
                # Roll back
                if bak:
                    shutil.copy2(bak, path)
                results.append((path, "FAILED sanity check - rolled back"))
            else:
                note = f"backup: {bak}" if bak else "created new"
                results.append((path, f"OK ({note})"))
        except (OSError, IOError) as e:
            results.append((path, f"ERROR: {e}"))

    print()
    for path, status in results:
        print(f"  {path:<36} {status}")

    print("\n[+] Done. Existing passwords are unaffected; new/changed passwords use the new policy.")
    print("    Note: PASS_MAX_DAYS only applies on next account/password change; run")
    print("    'chage -M 90 <user>' per user to force it immediately if needed.")


if __name__ == "__main__":
    main()
