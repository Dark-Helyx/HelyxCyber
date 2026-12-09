#!/usr/bin/env python3
# ============================================================
# password_harden.py
# Author: Dark-Helyx
# Purpose: Deploy preconfigured password policy settings to
#          /etc/security/pwquality.conf and /etc/login.defs.
#          - Backs up each target file with a timestamp first
#          - Writes atomically (temp file + os.replace)
#          - Sanity-checks pwquality.conf; rolls back on failure
# Run as root: sudo python3 password_harden.py
#   Dry run:     sudo python3 password_harden.py --dry-run
# ============================================================

import os
import sys
import shutil
import tempfile
import datetime

DRY_RUN = "--dry-run" in sys.argv

# --------------------------------------------------------------- your config
PWQUALITY_CONF = """\
# Configuration for systemwide password quality limits
# Hardened configuration — see pwquality.conf(5)

difok = 5
minlen = 16
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
minclass = 4
maxrepeat = 3
maxclassrepeat = 3
gecoscheck = 1
dictcheck = 1
usercheck = 1
usersubstr = 3
enforcing = 1
retry = 3
enforce_for_root
"""

LOGIN_DEFS = """\
# /etc/login.defs - hardened configuration — see login.defs(5)

MAIL_DIR        /var/mail
#MAIL_FILE      .mail

FAILLOG_ENAB		yes
LOG_UNKFAIL_ENAB	no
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
SYS_UID_MIN		  100
SYS_UID_MAX		  999

GID_MIN			 1000
GID_MAX			60000
SYS_GID_MIN		  100
SYS_GID_MAX		  999

LOGIN_RETRIES		3
LOGIN_TIMEOUT		60

CHFN_RESTRICT		frwh

DEFAULT_HOME	no

#USERDEL_CMD	/usr/sbin/userdel_local

USERGROUPS_ENAB yes

#MD5_CRYPT_ENAB	no

ENCRYPT_METHOD SHA512

SHA_CRYPT_MIN_ROUNDS 15000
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
"""

# ------------------------------------------------------------------ targets
TARGETS = [
    ("/etc/security/pwquality.conf", PWQUALITY_CONF),
    ("/etc/login.defs", LOGIN_DEFS),
]

TARGET_MODE = 0o644   # both files are normally root:root 0644


def backup(path):
    """Timestamped backup, preserving content (kept root-only readable)."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bak = f"{path}.bak_{ts}"
    shutil.copy2(path, bak)
    return bak


def atomic_write(path, content, mode=TARGET_MODE):
    """Write to a temp file in the same dir, fsync, then rename into place."""
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".harden_", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def sanity_check(path):
    """
    Best-effort validation of the written config.
    Returns True / False. Raises nothing.
      - pwquality.conf: every active line is 'key = value' or a bare flag
      - login.defs:     every active line is 'KEY value' or a bare keyword
    """
    try:
        with open(path) as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if "pwquality" in path:
                    if "=" in line:
                        k, v = line.split("=", 1)
                        if not k.strip() or not v.strip():
                            return False
                    elif len(line.split()) != 1:
                        return False
                else:
                    # login.defs: KEY value (2+ tokens) or bare keyword (1)
                    tokens = line.split()
                    if len(tokens) > 2 or not tokens[0][0].isalpha() and tokens[0][0] != "#":
                        return False
        return True
    except OSError:
        return False


def process_target(path, template):
    """Apply one target with backup -> write -> validate -> rollback."""
    bak = backup(path) if os.path.exists(path) else None
    if DRY_RUN:
        print(f"  [DRY RUN] would write {path}"
              + (f" (backup would be {bak})" if bak else " (new file)"))
        return f"DRY RUN ok"

    try:
        atomic_write(path, template)
    except OSError as e:
        return f"ERROR during write: {e}"

    if not sanity_check(path):
        # Roll back to backup, or remove the new file if none existed
        try:
            if bak:
                shutil.copy2(bak, path)
                os.chmod(path, TARGET_MODE)   # fix #2: restore correct perms
            else:
                os.unlink(path)               # fix #1: no backup -> remove bad file
            return "FAILED sanity check - rolled back"
        except OSError as e:
            return f"FAILED sanity check - ROLLBACK ALSO FAILED: {e} (backup: {bak})"

    note = f"backup: {bak}" if bak else "created new"
    return f"OK ({note})"


def main():
    if os.geteuid() != 0:
        print("[!] Not running as root - writes to /etc will fail. Use: sudo python3 harden_auth.py",
              file=sys.stderr)
        sys.exit(1)

    if not DRY_RUN:
        print("[*] Hardening password policy...")
    else:
        print("[*] DRY RUN - no files will be modified")

    results = []
    for path, template in TARGETS:
        results.append((path, process_target(path, template)))

    print()
    for path, status in results:
        print(f"  {path:<36} {status}")

    print("\n[+] Done. Existing passwords are unaffected; new/changed passwords use the new policy.")
    print("    Note: PASS_MAX_DAYS only applies on next account/password change; run")
    print("    'chage -M 90 <user>' per user to force it immediately if needed.")
    print("    Note: pwquality settings only take effect if libpwquality/PAM is installed;")
    print("    verify with: pam-auth-update --package   (Debian/Mint)")


if __name__ == "__main__":
    main()
