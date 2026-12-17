"""Output locations and ownership for files created by the TBM."""

import os
from pathlib import Path


TBM_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = TBM_DIR.parent / "Logs"
MANIFEST_DIR = TBM_DIR.parent / "Manifests"


def sudo_owner():
    if os.name != "posix" or os.geteuid() != 0:
        return None
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if uid is None and gid is None:
        return None
    if uid is None or gid is None or not uid.isdecimal() or not gid.isdecimal():
        raise ValueError("SUDO_UID and SUDO_GID must both be numeric")
    return int(uid), int(gid)


def set_file_owner(file):
    owner = sudo_owner()
    if owner is not None:
        os.fchown(file.fileno(), *owner)


def ensure_output_dir(path):
    path = Path(path)
    try:
        path.mkdir(parents=True)
    except FileExistsError:
        if not path.is_dir():
            raise
    else:
        owner = sudo_owner()
        if owner is not None:
            os.chown(path, *owner)
