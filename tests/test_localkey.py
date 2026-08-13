import shutil
import stat
import subprocess
from unittest import mock

import pytest

from trezor_coldkey import localkey


@pytest.mark.parametrize(("value", "seconds"), [
    ("never", 0), ("30", 30 * 86400), ("2w", 14 * 86400),
    ("6m", 180 * 86400), ("1y", 365 * 86400),
])
def test_expiration(value, seconds):
    assert localkey.expiration(value) == seconds


@pytest.mark.parametrize(("record", "expected"), [
    ({"length": "255", "algo": "18", "curve": "cv25519"}, "cv25519"),
    ({"length": "3072", "algo": "1", "curve": ""}, "rsa3072"),
])
def test_resolved_algorithm(record, expected):
    assert localkey._algorithm(record) == expected


def test_pinentry_resolves_explicit_program_on_path(monkeypatch, tmp_path):
    executable = tmp_path / "pinentry-example"
    executable.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setattr(localkey.shutil, "which", lambda name: (
        str(executable) if name == "pinentry-example" else None
    ))
    monkeypatch.setattr(localkey.keyring, "get_pinentry_binary", lambda: None)

    assert localkey.pinentry("pinentry-example") == str(executable)


def test_pinentry_expands_home(monkeypatch, tmp_path):
    executable = tmp_path / "bin" / "pinentry-example"
    executable.parent.mkdir()
    executable.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(localkey.shutil, "which", lambda _: None)

    assert localkey.pinentry("~/bin/pinentry-example") == str(executable)


def test_private_key_install_is_exclusive_and_private(tmp_path):
    source = tmp_path / "source.key"
    destination = tmp_path / "keys" / "destination.key"
    source.write_bytes(b"private key")

    localkey.install_private(source, destination)

    assert destination.read_bytes() == b"private key"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        localkey.install_private(source, destination)


def test_private_key_install_removes_partial_file(monkeypatch, tmp_path):
    source = tmp_path / "source.key"
    destination = tmp_path / "keys" / "destination.key"
    source.write_bytes(b"private key")

    def fail_copy(_, output):
        output.write(b"partial")
        raise OSError("copy failed")

    monkeypatch.setattr(localkey.shutil, "copyfileobj", fail_copy)

    with pytest.raises(OSError, match="copy failed"):
        localkey.install_private(source, destination)
    assert not destination.exists()


def test_generated_key_sets_passphrase_for_exact_fingerprint(monkeypatch, tmp_path):
    run = mock.Mock()
    monkeypatch.setattr(localkey.subprocess, "run", run)
    generated = localkey.GeneratedKey(
        public=mock.Mock(), signer=None, private=tmp_path / "private.key",
        gpg="custom-gpg", home=tmp_path, fingerprint="FINGERPRINT",
    )

    generated.set_passphrase()

    run.assert_called_once_with(
        ["custom-gpg", "--homedir", str(tmp_path), "--change-passphrase",
         "FINGERPRINT!"],
        check=True,
    )


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
def test_generation_and_signing_precede_passphrase_protection(tmp_path):
    log = tmp_path / "pinentry.log"
    pinentry = tmp_path / "pinentry-test"
    pinentry.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"log = open({str(log)!r}, 'a', encoding='utf-8')\n"
        "print('OK test pinentry', flush=True)\n"
        "for line in sys.stdin:\n"
        "    command = line.rstrip('\\n')\n"
        "    print(command, file=log, flush=True)\n"
        "    if command.startswith('GETPIN'):\n"
        "        print('D disposable test passphrase')\n"
        "    print('OK', flush=True)\n",
        encoding="utf-8",
    )
    pinentry.chmod(0o755)

    with localkey.generate("gpg", "sign", "ed25519", str(pinentry)) as generated:
        assert b"protected-private-key" not in generated.private.read_bytes()
        generated.signer(b"\0" * 32)
        assert not log.exists()

        generated.set_passphrase()

        assert b"protected-private-key" in generated.private.read_bytes()
        assert log.read_text(encoding="utf-8").count("GETPIN") == 2


def test_secret_key_available_uses_selected_gpg_and_exact_fingerprint(monkeypatch, tmp_path):
    fingerprint = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF01234567")
    encoded = fingerprint.hex().upper()
    listing = mock.MagicMock(returncode=0)
    listing.__iter__.return_value = iter([{"fingerprint": encoded}])
    metadata = mock.Mock(return_value=listing)
    monkeypatch.setattr(localkey.keyrings, "metadata", metadata)

    assert localkey.secret_key_available("custom-gpg", tmp_path, fingerprint)
    metadata.assert_called_once_with(
        "custom-gpg", tmp_path, secret=True, selector=f"{encoded}!", check=False
    )


def test_secret_key_available_rejects_agent_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(
        localkey.keyrings, "metadata", mock.Mock(return_value=mock.Mock(returncode=2))
    )

    assert not localkey.secret_key_available("gpg", tmp_path, b"\0" * 20)


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("false"),
    reason="GnuPG or false is not installed",
)
def test_secret_key_available_rejects_invalid_configured_agent(gnupg_root):
    home = gnupg_root / "broken-agent"
    home.mkdir(mode=0o700)
    name = "Coldkey configured agent test"
    subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
         "--quick-generate-key", name, "ed25519", "sign", "0"],
        check=True,
    )
    key = localkey.keyrings.metadata("gpg", home, secret=True, selector=name)[0]
    subprocess.run(
        ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
        check=False,
    )
    (home / "gpg.conf").write_text(
        f"agent-program {shutil.which('false')}\n", encoding="utf-8"
    )

    with pytest.raises(subprocess.CalledProcessError):
        localkey.keyrings.metadata(
            "gpg", home, secret=True, selector=f"{key['fingerprint']}!"
        )
    assert not localkey.secret_key_available(
        "gpg", home, bytes.fromhex(key["fingerprint"])
    )
