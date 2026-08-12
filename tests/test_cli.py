import shutil
import subprocess
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from unittest import mock

import pytest

from trezor_coldkey import cli


def test_creation_time_timestamp(monkeypatch):
    assert cli._creation_time("981191106") == 981191106
    monkeypatch.setattr(cli.time, "time", lambda: 981191106)
    assert cli._creation_time(None) == 981191106


@pytest.mark.parametrize("value", ["0", "-1", "1970-01-01", "bad"])
def test_creation_time_rejects_epoch_and_invalid(value):
    with pytest.raises(ValueError):
        cli._creation_time(value)


@pytest.mark.skipif(not shutil.which("gpg"), reason="GnuPG is not installed")
def test_primary_preserves_unusual_uid(gnupg_root):
    home = gnupg_root / "primary"
    home.mkdir(mode=0o700)
    user_id = "Jos\u00e9 / C:\\Keys: laptop"
    subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
         "--quick-generate-key", user_id, "ed25519", "cert", "0"],
        check=True,
    )

    fingerprint, selected_uid = cli._primary("gpg", home, user_id)
    assert selected_uid == user_id
    spaced = " ".join(fingerprint[index:index + 4]
                      for index in range(0, len(fingerprint), 4))
    assert cli._primary("gpg", home, spaced) == (fingerprint, user_id)


def test_primary_rejects_key_without_uid(monkeypatch):
    monkeypatch.setattr(
        cli.keyrings, "metadata",
        lambda *_: [{"fingerprint": "A" * 40, "uids": []}],
    )

    with pytest.raises(ValueError, match="no user ID"):
        cli._primary("gpg", Path("/keys"), "A" * 40)


def test_commands_are_exposed():
    assert cli.__version__ == version("trezor-coldkey")
    for command in ["init", "local-subkey"]:
        assert cli.parse_args([command, "fingerprint"]).function.__name__ == command.replace(
            "-", "_"
        )
    assert cli.parse_args(["gpg", "--list-keys"]).function.__name__ == "run_gpg"
    assert cli.parse_args(["sync"]).function.__name__ == "sync"


def test_gpg_arguments_are_forwarded_verbatim():
    args = cli.parse_args([
        "--homedir", "/trezor", "gpg", "--homedir", "/not-a-wrapper-option",
    ])
    assert args.homedir == "/trezor"
    assert args.gpg_arguments == ["--homedir", "/not-a-wrapper-option"]


def test_gpg_help_stays_in_trezor_home_without_sync(monkeypatch):
    args = cli.parse_args(["gpg", "--help"])
    run = mock.Mock(return_value=mock.Mock(returncode=0))
    monkeypatch.setattr(cli.subprocess, "run", run)
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli.keyrings, "trezor_home", lambda _: Path("/trezor"))
    public_state = mock.Mock(return_value=b"same")
    monkeypatch.setattr(cli.keyrings, "public_state", public_state)

    assert cli.run_gpg(args) == 0
    run.assert_called_once_with(["gpg", "--homedir", "/trezor", "--help"], check=True)
    assert public_state.call_count == 2


def test_gpg_warns_when_trezor_public_state_changes(monkeypatch, capsys):
    args = cli.parse_args(["gpg", "--quick-set-expire", "FPR", "1y"])
    monkeypatch.setattr(cli.subprocess, "run", mock.Mock(return_value=mock.Mock(returncode=0)))
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli.keyrings, "trezor_home", lambda _: Path("/trezor"))
    public_state = mock.Mock(side_effect=[b"old", b"new"])
    monkeypatch.setattr(cli.keyrings, "public_state", public_state)

    assert cli.run_gpg(args) == 0
    assert "trezor-coldkey sync" in capsys.readouterr().err
    assert public_state.call_count == 2


def test_init_places_curve_without_splitting_homedir(monkeypatch):
    args = cli.parse_args([
        "--homedir", "/trezor", "--local-gnupghome", "/daily",
        "init", "John Doe", "--time", "1", "--curve", "ed25519",
    ])
    run = mock.Mock()
    monkeypatch.setattr(cli.subprocess, "run", run)
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli, "_trezor_gpg", lambda: "/venv/bin/trezor-gpg")
    monkeypatch.setattr(cli, "_primary", lambda *_: ("FINGERPRINT", "John Doe"))
    sync_public = mock.Mock()
    monkeypatch.setattr(cli.keyrings, "sync_public", sync_public)

    cli.init(args)

    assert run.call_args_list[0].args[0] == [
        "/venv/bin/trezor-gpg", "init", "--homedir", str(Path("/trezor")), "--time", "1",
        "--ecdsa-curve", "ed25519", "John Doe",
    ]
    assert run.call_args_list[0].kwargs["env"]["PATH"].split(":", 1)[0] == "/venv/bin"
    sync_public.assert_called_once_with(
        "gpg", Path("/trezor"), Path("/daily"), "FINGERPRINT"
    )


def test_local_subkey_removes_incompatible_private_key_before_trezor_import(
        monkeypatch, tmp_path):
    trezor_home, local_home = tmp_path / "trezor", tmp_path / "local"
    source = tmp_path / "generated.key"
    source.write_bytes(b"private")
    public = mock.Mock(algorithm="ed25519")
    public.fingerprint.return_value = b"\x01" * 20

    @contextmanager
    def generated(*_):
        yield public, None, source

    class Device:
        ui = None

    args = cli.parse_args(["local-subkey", "PRIMARY"])
    monkeypatch.setattr(cli, "_homes", lambda _: (trezor_home, local_home))
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli, "_primary", lambda *_: ("PRIMARY", "John Doe / Test"))
    monkeypatch.setattr(cli.keyrings, "export_public", lambda *_: b"primary")
    monkeypatch.setattr(
        cli.decode, "parse_packets",
        lambda _: iter([{"type": "pubkey", "curve_oid": b"curve"}]),
    )
    monkeypatch.setattr(cli.protocol, "get_curve_name_by_oid", lambda _: "ed25519")
    monkeypatch.setattr(cli.client, "create_identity", lambda **_: object())
    monkeypatch.setattr(cli.trezor, "Trezor", Device)
    monkeypatch.setattr(cli.ui, "UI", lambda **_: object())
    monkeypatch.setattr(cli.client, "Client", lambda **_: mock.Mock())
    monkeypatch.setattr(cli.localkey, "generate", generated)
    monkeypatch.setattr(cli.openpgp, "bind_subkey", lambda *_: b"certificate")
    monkeypatch.setattr(cli.localkey, "secret_key_available", lambda *_: False)
    run = mock.Mock()
    monkeypatch.setattr(cli.subprocess, "run", run)

    with pytest.raises(ValueError, match="configured GnuPG agent"):
        cli.local_subkey(args)

    destination = local_home / "private-keys-v1.d" / source.name
    assert not destination.exists()
    assert run.call_count == 1
    assert run.call_args.args[0] == ["gpg", "--homedir", str(local_home), "--import"]
