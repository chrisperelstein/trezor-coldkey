import subprocess
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def gnupg_root():
    """Provide short-lived GnuPG homes with reliable agent cleanup."""
    with tempfile.TemporaryDirectory(prefix="tck-", dir="/tmp") as value:
        root = Path(value)
        try:
            yield root
        finally:
            for home in root.iterdir():
                if home.is_dir():
                    subprocess.run(
                        ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                        check=False,
                    )
