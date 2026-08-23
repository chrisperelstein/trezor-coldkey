import functools
import shutil
import subprocess
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from unittest import mock

import pytest
from libagent import formats
from libagent.device.fake_device import FakeDevice
from libagent.gpg import client, encode, protocol

from trezor_coldkey import cli, localkey


@contextmanager
def regular_agent(*_):
    yield [
        "gpg", "--homedir", "/trezor", "--agent-program", "/usr/bin/gpg-agent",
    ]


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

    fingerprint = cli._primary("gpg", home, user_id)
    spaced = " ".join(fingerprint[index:index + 4]
                      for index in range(0, len(fingerprint), 4))
    assert cli._primary("gpg", home, spaced) == fingerprint


def test_primary_rejects_key_without_uid(monkeypatch):
    monkeypatch.setattr(
        cli.keyrings, "metadata",
        lambda *_: [{"fingerprint": "A" * 40, "uids": []}],
    )

    with pytest.raises(ValueError, match="no user ID"):
        cli._primary("gpg", Path("/keys"), "A" * 40)


def test_primary_requires_selection_when_home_has_multiple_keys(monkeypatch):
    keys = [
        {"fingerprint": "A" * 40, "uids": ["First"]},
        {"fingerprint": "B" * 40, "uids": ["Second"]},
    ]
    monkeypatch.setattr(cli.keyrings, "metadata", lambda *_: keys)

    with pytest.raises(ValueError, match="exactly one primary"):
        cli._primary("gpg", Path("/keys"))
    assert cli._primary("gpg", Path("/keys"), "B" * 40) == "B" * 40


def test_commands_are_exposed():
    assert cli.__version__ == version("trezor-coldkey")
    for command in ["init", "local-subkey"]:
        assert cli.parse_args([command, "fingerprint"]).function.__name__ == command.replace(
            "-", "_"
        )
    assert cli.parse_args(["gpg", "--list-keys"]).function.__name__ == "run_gpg"
    assert cli.parse_args(["forget-subkey", "fingerprint"]).function.__name__ == (
        "forget_subkey"
    )
    assert cli.parse_args(["forget-key", "fingerprint"]).function.__name__ == "forget_key"
    assert cli.parse_args(["sync"]).function.__name__ == "sync"
    assert cli.parse_args(["sync", "fingerprint"]).primary == "fingerprint"


@pytest.mark.parametrize("arguments", [
    ["--homedir", "/other"],
    ["--homedir=/other"],
    ["--agent-program", "/other/agent"],
    ["--agent-program=/other/agent"],
])
def test_gpg_rejects_home_and_agent_overrides(monkeypatch, arguments):
    args = cli.parse_args(["gpg"] + arguments)
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli.keyrings, "trezor_home", lambda _: Path("/trezor"))

    with pytest.raises(ValueError, match="cannot override"):
        cli.run_gpg(args)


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


def test_regular_agent_command_stops_agent_before_and_after(monkeypatch):
    monkeypatch.setattr(cli.gpgtools, "companion", lambda *_: "gpgconf")
    monkeypatch.setattr(cli, "_regular_agent_binary", lambda _: "/usr/bin/gpg-agent")
    run = mock.Mock()
    monkeypatch.setattr(cli.subprocess, "run", run)

    with cli._regular_agent_command("gpg", Path("/trezor")) as command:
        assert command == [
            "gpg", "--homedir", "/trezor", "--agent-program", "/usr/bin/gpg-agent",
        ]

    stop = ["gpgconf", "--homedir", "/trezor", "--kill", "gpg-agent"]
    assert run.call_args_list == [
        mock.call(stop, check=False),
        mock.call(stop, check=False),
    ]


def test_forget_subkey_uses_regular_agent(monkeypatch, capsys):
    args = cli.parse_args(["--homedir", "/trezor", "forget-subkey", "SUBKEY"])
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    position = mock.Mock(side_effect=[("PRIMARY", 3), ValueError("not found")])
    monkeypatch.setattr(cli.keyrings, "subkey_position", position)
    monkeypatch.setattr(cli, "_regular_agent_command", regular_agent)
    quiet_run = mock.Mock()
    monkeypatch.setattr(cli, "_quiet_run", quiet_run)

    cli.forget_subkey(args)

    quiet_run.assert_called_once_with(
        ["gpg", "--homedir", "/trezor", "--agent-program", "/usr/bin/gpg-agent",
         "--batch", "--command-fd", "0", "--edit-key", "PRIMARY"],
        input_bytes=b"key 3\ndelkey\ny\nsave\n",
    )
    assert "later sync can restore it" in capsys.readouterr().err


def test_sync_selects_one_primary_certificate(monkeypatch):
    args = cli.parse_args([
        "--homedir", "/trezor", "--local-gnupghome", "/local",
        "sync", "PRIMARY",
    ])
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli, "_primary", lambda *_: "FINGERPRINT")
    sync_both = mock.Mock()
    monkeypatch.setattr(cli.keyrings, "sync_both", sync_both)

    cli.sync(args)

    sync_both.assert_called_once_with(
        "gpg", Path("/trezor"), Path("/local"), "FINGERPRINT"
    )


def test_forget_key_uses_regular_agent(monkeypatch, capsys):
    fingerprint = "F" * 40
    args = cli.parse_args(["--homedir", "/trezor", "forget-key", fingerprint])
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    primary = mock.Mock(side_effect=[fingerprint, ValueError("not found")])
    monkeypatch.setattr(cli, "_primary", primary)
    monkeypatch.setattr(cli, "_regular_agent_command", regular_agent)
    quiet_run = mock.Mock()
    monkeypatch.setattr(cli, "_quiet_run", quiet_run)

    cli.forget_key(args)

    quiet_run.assert_called_once_with(
        ["gpg", "--homedir", "/trezor", "--agent-program", "/usr/bin/gpg-agent",
         "--batch", "--yes", "--delete-key", fingerprint]
    )
    assert "later sync can restore it" in capsys.readouterr().err


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
def test_forget_key_removes_only_selected_public_certificate(monkeypatch, gnupg_root):
    home = gnupg_root / "forget-key"
    home.mkdir(mode=0o700)
    fingerprints = []
    for name in ("Retained certificate", "Forgotten certificate"):
        subprocess.run(
            ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
             "--quick-generate-key", name, "ed25519", "cert", "0"],
            check=True,
        )
        fingerprints.append(cli.keyrings.metadata("gpg", home, selector=name)[0]["fingerprint"])
    subprocess.run(
        ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], check=False,
    )
    shutil.rmtree(home / "private-keys-v1.d")
    args = cli.parse_args([
        "--homedir", str(home), "forget-key", fingerprints[1],
    ])
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")

    cli.forget_key(args)

    assert [key["fingerprint"] for key in cli.keyrings.metadata("gpg", home)] == [
        fingerprints[0]
    ]


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
def test_forget_subkey_removes_only_selected_public_packet(
        monkeypatch, gnupg_root, capsys):
    home = gnupg_root / "forget-subkey"
    home.mkdir(mode=0o700)
    name = "Coldkey forget-subkey test"
    subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
         "--quick-generate-key", name, "ed25519", "cert", "0"],
        check=True,
    )
    primary = cli.keyrings.metadata("gpg", home, selector=name)[0]["fingerprint"]
    for usage in ("sign", "auth"):
        subprocess.run(
            ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
             "--quick-add-key", primary, "ed25519", usage, "0"],
            check=True,
        )
    subkeys = list(
        cli.keyrings.metadata("gpg", home, selector=primary)[0]["subkey_info"].values()
    )
    selected, retained = (subkey["fingerprint"] for subkey in subkeys)
    subprocess.run(
        ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], check=False,
    )
    shutil.rmtree(home / "private-keys-v1.d")
    args = cli.parse_args([
        "--homedir", str(home), "forget-subkey", selected,
    ])
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    capsys.readouterr()

    cli.forget_subkey(args)

    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == (
        "Removed the public subkey from the Trezor home. A later sync can restore it.\n"
    )
    remaining = list(
        cli.keyrings.metadata("gpg", home, selector=primary)[0]["subkey_info"].values()
    )
    assert [subkey["fingerprint"] for subkey in remaining] == [retained]


def test_quiet_run_replays_gpg_diagnostics(monkeypatch, capsys):
    error = subprocess.CalledProcessError(2, ["gpg"], stderr=b"gpg: failed\n")
    monkeypatch.setattr(cli.subprocess, "run", mock.Mock(side_effect=error))

    with pytest.raises(subprocess.CalledProcessError):
        cli._quiet_run(["gpg"])

    assert capsys.readouterr().err == "gpg: failed\n"


@pytest.mark.parametrize("existing_home", [False, True])
def test_init_places_curve_without_splitting_homedir(
        monkeypatch, capsys, tmp_path, existing_home):
    trezor_home = tmp_path / "trezor"
    if existing_home:
        trezor_home.mkdir()
    args = cli.parse_args([
        "--homedir", str(trezor_home),
        "--local-gnupghome", str(tmp_path / "daily"),
        "init", "John Doe", "--time", "1", "--curve", "ed25519",
    ])
    run = mock.Mock()
    monkeypatch.setattr(cli.subprocess, "run", run)
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli, "_trezor_gpg", lambda: "/venv/bin/trezor-gpg")
    monkeypatch.setattr(cli, "_primary", lambda *_: "FINGERPRINT")
    kill_agent = mock.Mock()
    monkeypatch.setattr(cli.gpgtools, "kill_agent", kill_agent)
    sync_public = mock.Mock()
    monkeypatch.setattr(cli.keyrings, "sync_public", sync_public)

    cli.init(args)

    assert run.call_args_list[0].args[0] == [
        "/venv/bin/trezor-gpg", "init", "--homedir", str(trezor_home),
        "--time", "1",
        "--ecdsa-curve", "ed25519", "John Doe",
    ]
    assert run.call_args_list[0].kwargs["env"]["PATH"].split(":", 1)[0] == "/venv/bin"
    if existing_home:
        kill_agent.assert_not_called()
    else:
        kill_agent.assert_called_once_with("gpg", trezor_home)
    sync_public.assert_called_once_with(
        "gpg", trezor_home, tmp_path / "daily", "FINGERPRINT"
    )
    assert capsys.readouterr().out == (
        "creation time: 1\nfingerprint: FINGERPRINT\n"
    )


def test_hardware_signer_matches_identity_across_all_uids():
    identity = client.create_identity(
        user_id="Original identity", curve_name=formats.CURVE_NIST256
    )
    hardware = client.Client(FakeDevice())
    public = protocol.PublicKey(
        formats.CURVE_NIST256, 1, hardware.pubkey(identity)
    )
    certificate = encode.create_primary(
        "Original identity", public,
        functools.partial(hardware.sign, identity=identity),
    )
    packets = list(localkey._packets(certificate))
    certificate = (
        protocol.packet(*packets[0])
        + protocol.packet(13, b"Wrong identity first")
        + b"".join(protocol.packet(*packet) for packet in packets[1:])
    )

    device = FakeDevice()
    options_getter = mock.Mock()
    device.ui = mock.Mock(options_getter=options_getter)
    signer = cli._hardware_signer(device, certificate)
    digest = b"\0" * 32

    assert signer(digest=digest) == hardware.sign(identity=identity, digest=digest)
    assert device.ui.options_getter is options_getter


def test_local_subkey_removes_incompatible_private_key_before_trezor_import(
        monkeypatch, tmp_path):
    trezor_home, local_home = tmp_path / "trezor", tmp_path / "local"
    source = tmp_path / "generated.key"
    source.write_bytes(b"private")
    public = mock.Mock(algorithm="ed25519")
    public.fingerprint.return_value = b"\x01" * 20
    generated_key = mock.Mock(public=public, signer=None, private=source)

    @contextmanager
    def generated(*_):
        yield generated_key

    class Device:
        ui = None

    args = cli.parse_args(["local-subkey", "PRIMARY"])
    monkeypatch.setattr(cli, "_homes", lambda *_: (trezor_home, local_home))
    monkeypatch.setattr(cli, "_gpg", lambda: "gpg")
    monkeypatch.setattr(cli, "_primary", lambda *_: "PRIMARY")
    monkeypatch.setattr(cli.keyrings, "export_public", lambda *_: b"primary")
    monkeypatch.setattr(
        cli.decode, "parse_packets",
        lambda _: iter([{"type": "pubkey", "curve_oid": b"curve"}]),
    )
    monkeypatch.setattr(cli.trezor, "Trezor", Device)
    monkeypatch.setattr(cli.ui, "UI", lambda **_: object())
    monkeypatch.setattr(cli, "_hardware_signer", lambda *_: mock.Mock())
    monkeypatch.setattr(cli.localkey, "generate", generated)
    monkeypatch.setattr(cli.openpgp, "bind_subkey", lambda *_, **__: b"certificate")
    monkeypatch.setattr(cli.localkey, "secret_key_available", lambda *_: False)
    run = mock.Mock()
    monkeypatch.setattr(cli.subprocess, "run", run)

    with pytest.raises(ValueError, match="configured GnuPG agent"):
        cli.local_subkey(args)

    destination = local_home / "private-keys-v1.d" / source.name
    generated_key.set_passphrase.assert_called_once_with()
    assert not destination.exists()
    assert run.call_count == 1
    assert run.call_args.args[0] == ["gpg", "--homedir", str(local_home), "--import"]
