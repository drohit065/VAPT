"""Extract a zip keeping its Unix file modes and symlinks; everything ends up world-readable (like
`chmod -R a+rX`).

Used in the worker image build instead of `unzip` (not in the slim base image) and `chmod -R`: on hosts
with an old runc / libseccomp, the chmod of newer coreutils (Debian 13) fails with "Operation not
permitted", while Python's os.chmod uses the older system call that those hosts allow.

Usage: python unzip_keep_modes.py <archive.zip> <destination dir>
"""
import os
import stat
import sys
import zipfile


def main(src: str, dest: str) -> None:
    os.makedirs(dest, exist_ok=True)
    root = os.path.realpath(dest)
    with zipfile.ZipFile(src) as z:
        for info in z.infolist():
            target = os.path.normpath(os.path.join(root, info.filename))
            if not (target == root or target.startswith(root + os.sep)):
                sys.exit(f"unsafe path in archive: {info.filename}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.symlink(z.read(info).decode(), target)
                continue
            path = z.extract(info, root)
            if not info.is_dir():
                perm = (mode & 0o777) or 0o644
                os.chmod(path, perm | 0o444 | (0o111 if perm & 0o100 else 0))
    for d, _dirs, _files in os.walk(root):
        os.chmod(d, 0o755)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
