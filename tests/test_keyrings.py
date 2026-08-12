import shutil
import subprocess
from unittest import mock

import pytest

from trezor_coldkey import keyrings


def test_home_precedence(monkeypatch):
    monkeypatch.setenv("TREZOR_GNUPGHOME", "/trezor")
    monkeypatch.setenv("GNUPGHOME", "/daily")
    assert str(keyrings.trezor_home()) == "/trezor"
    assert str(keyrings.local_home()) == "/daily"


def test_trezor_home_matches_upstream_default(monkeypatch, tmp_path):
    monkeypatch.delenv("TREZOR_GNUPGHOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert keyrings.trezor_home() == tmp_path / ".gnupg" / "trezor"


def test_same_home_rejected():
    with pytest.raises(ValueError):
        keyrings.homes("/same", "/same")


@pytest.mark.parametrize(("trezor_state", "local_state", "expected"), [
    (b"trezor", b"local", [("/trezor", b"local"), ("/local", b"trezor")]),
    (b"trezor", b"", [("/local", b"trezor")]),
    (b"", b"local", [("/trezor", b"local")]),
])
def test_sync_both_bootstraps_either_home(
        monkeypatch, trezor_state, local_state, expected):
    monkeypatch.setattr(
        keyrings, "public_state", mock.Mock(side_effect=[trezor_state, local_state])
    )
    imported = mock.Mock()
    monkeypatch.setattr(keyrings, "import_public", imported)

    keyrings.sync_both("gpg", "/trezor", "/local")

    assert [(str(call.args[1]), call.args[2]) for call in imported.call_args_list] == expected


def test_sync_both_rejects_two_empty_homes(monkeypatch):
    monkeypatch.setattr(keyrings, "public_state", mock.Mock(side_effect=[b"", b""]))

    with pytest.raises(KeyError, match="both public keyrings are empty"):
        keyrings.sync_both("gpg", "/trezor", "/local")


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
def test_sync_public_copies_multiple_certificates_and_rejects_empty_source(gnupg_root):
    source, destination, empty = (
        gnupg_root / name for name in ("source", "destination", "empty")
    )
    for home in (source, destination, empty):
        home.mkdir(mode=0o700)
    with pytest.raises(KeyError, match="public certificates"):
        keyrings.sync_public("gpg", empty, destination)
    for name in ("John Doe", "Jane Doe"):
        subprocess.run(
            ["gpg", "--homedir", str(source), "--batch", "--passphrase", "",
             "--quick-generate-key", name, "ed25519", "cert", "0"],
            check=True,
        )
    keyrings.sync_public("gpg", source, destination)
    listing = subprocess.run(
        ["gpg", "--homedir", str(destination), "--with-colons", "--list-keys"],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    assert sum(line.startswith("pub:") for line in listing.splitlines()) == 2
