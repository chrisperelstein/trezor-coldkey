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


def test_same_existing_directory_rejected_by_identity(monkeypatch, tmp_path):
    trezor, local = tmp_path / "trezor", tmp_path / "local"
    trezor.mkdir()
    local.mkdir()
    monkeypatch.setattr(type(trezor), "samefile", lambda *_: True)

    with pytest.raises(ValueError):
        keyrings.homes(trezor, local)


def test_subkey_position_requires_exact_fingerprint(monkeypatch):
    monkeypatch.setattr(keyrings, "metadata", lambda *_: [{
        "fingerprint": "P" * 40,
        "subkey_info": {
            "first": {"fingerprint": "A" * 40},
            "second": {"fingerprint": "B" * 40},
        },
    }])

    assert keyrings.subkey_position("gpg", "/home", " ".join(["BBBB"] * 10)) == (
        "P" * 40, 2
    )
    with pytest.raises(ValueError, match="exactly one subkey"):
        keyrings.subkey_position("gpg", "/home", "P" * 40)


@pytest.mark.parametrize(("local_state", "expected"), [
    (b"local", [("/trezor", b"local"), ("/local", b"trezor")]),
    (b"", [("/local", b"trezor")]),
])
def test_sync_both_bootstraps_local_home(monkeypatch, local_state, expected):
    export = mock.Mock(return_value=b"trezor")
    monkeypatch.setattr(keyrings, "export_public", export)
    state = mock.Mock(return_value=local_state)
    monkeypatch.setattr(keyrings, "public_state", state)
    imported = mock.Mock()
    monkeypatch.setattr(keyrings, "import_public", imported)

    keyrings.sync_both("gpg", "/trezor", "/local", "FINGERPRINT")

    assert [(str(call.args[1]), call.args[2]) for call in imported.call_args_list] == expected
    export.assert_called_once_with("gpg", "/trezor", "FINGERPRINT")
    state.assert_called_once_with("gpg", "/local", "FINGERPRINT")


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


@pytest.mark.skipif(not shutil.which("gpg"), reason="GnuPG is not installed")
def test_sync_both_does_not_copy_unrelated_certificates(gnupg_root):
    trezor, local = gnupg_root / "trezor", gnupg_root / "local"
    trezor.mkdir(mode=0o700)
    local.mkdir(mode=0o700)
    fingerprints = []
    for name in ("Selected key", "Unrelated key"):
        subprocess.run(
            ["gpg", "--homedir", str(local), "--batch", "--passphrase", "",
             "--quick-generate-key", name, "ed25519", "cert", "0"],
            check=True,
        )
        fingerprints.append(keyrings.metadata("gpg", local, selector=name)[0]["fingerprint"])
    keyrings.sync_public("gpg", local, trezor, fingerprints[0])

    keyrings.sync_both("gpg", trezor, local, fingerprints[0])

    assert [key["fingerprint"] for key in keyrings.metadata("gpg", trezor)] == [
        fingerprints[0]
    ]
