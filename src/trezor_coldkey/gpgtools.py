"""Locate companion programs from the selected GnuPG installation."""

import os
import shutil
import subprocess
from pathlib import Path


def companion(gpg, name):
    selected = shutil.which(str(gpg)) or str(gpg)
    candidate = Path(selected).with_name(name)
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    executable = shutil.which(name)
    if executable is None:
        raise FileNotFoundError(f"{name} not found")
    return executable


def kill_agent(gpg, homedir):
    subprocess.run(
        [companion(gpg, "gpgconf"), "--homedir", str(homedir), "--kill", "gpg-agent"],
        check=False,
    )
