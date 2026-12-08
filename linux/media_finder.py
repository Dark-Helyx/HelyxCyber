#!/usr/bin/env python3
# ============================================================
# media_finder.py
# Author: Dark-Helyx
# Purpose: Find (NOT delete) media and other prohibited files
#          on CyberPatriot Linux images. Points are often lost
#          for illegal media (music, videos, pictures) left on
#          the image. This only REPORTS what it finds.
# Run as root: sudo python3 media_finder.py
# ============================================================

import os
import sys

# Extensions that have appeared in CyberPatriot or are commonly checked.
# Media:
MEDIA_EXTS = {
    ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".flv", ".webm",
    ".m4a", ".m4v", ".wav", ".flac", ".aac", ".ogg", ".wma",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".webp",
    ".svg", ".heic", ".raw", ".ico",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz",   # archive stashes
    ".iso", ".dmg", ".img",
}
# Documents/other things the checklist sometimes flags:
DOC_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".odt",
    ".exe", ".msi", ".bat", ".ps1",     # Windows files that shouldn't exist on Linux
    ".torrent", ".key", ".reg",
}

# Directories to skip (system noise, false positives)
SKIP_DIRS = [
    "/proc", "/sys", "/dev", "/run",
    "/usr/share", "/usr/lib", "/lib", "/lib64",
    "/var/lib", "/opt/google", "/snap",
    "/usr/share/icons", "/usr/share/backgrounds", "/usr/share/sounds",
]

found = []


def is_skippable(path):
    for d in SKIP_DIRS:
        if path == d or path.startswith(d + "/"):
            return True
    return False


def scan(root):
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        # Prune skip dirs in-place for speed
        dirnames[:] = [d for d in dirnames if not is_skippable(os.path.join(dirpath, d))]
        for name in filenames:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            size = 0
            try:
                size = os.path.getsize(path)
            except (OSError, PermissionError):
                continue
            if ext in MEDIA_EXTS:
                found.append((path, "MEDIA", size))
            elif ext in DOC_EXTS:
                found.append((path, "DOC/OTHER", size))


def main():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Run as root for a full scan: sudo python3 media_finder.py")

    print("=" * 50)
    print("HelyxCyber Media Finder (REPORT ONLY - nothing deleted)")
    print("=" * 50)

    scan("/")
    found.sort(key=lambda x: x[0])

    report_path = os.path.expanduser("~/Desktop/media_finder_report.txt")
    try:
        out = open(report_path, "w")
        save = True
    except OSError:
        out = sys.stdout
        save = False

    out.write(f"{'Category':<10} {'Size (KB)':>10}  Path\n")
    out.write("-" * 80 + "\n")
    for path, category, size in found:
        out.write(f"{category:<10} {size // 1024:>10}  {path}\n")

    counts = {}
    for _, c, _ in found:
        counts[c] = counts.get(c, 0) + 1

    print(f"[*] Scan complete.")
    print(f"[*] MEDIA files found:   {counts.get('MEDIA', 0)}")
    print(f"[*] DOC/OTHER found:     {counts.get('DOC/OTHER', 0)}")
    if save:
        out.close()
        print(f"[*] Full report saved to: {report_path}")


if __name__ == "__main__":
    main()
