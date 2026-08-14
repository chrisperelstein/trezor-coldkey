from unittest import mock

import pytest

from trezor_coldkey import agent


def test_change_passphrase_uses_cache_nonce(monkeypatch, tmp_path):
    connection = mock.MagicMock()
    sock = connection.__enter__.return_value
    monkeypatch.setattr(agent, "_connect", mock.Mock(return_value=connection))
    command = mock.Mock()
    monkeypatch.setattr(agent, "_command", command)

    agent.change_passphrase("custom-gpg", tmp_path, "KEYGRIP", "CACHE-NONCE")

    agent._connect.assert_called_once_with("custom-gpg", tmp_path)
    command.assert_has_calls([
        mock.call(sock, "SETKEYDESC Coldkey for Trezor local subkey"),
        mock.call(sock, "PASSWD --preset --cache-nonce=CACHE-NONCE KEYGRIP"),
    ])


def test_preset_passphrase_uses_confidential_agent_command(monkeypatch, tmp_path):
    connection = mock.MagicMock()
    sock = connection.__enter__.return_value
    monkeypatch.setattr(agent, "_connect", mock.Mock(return_value=connection))
    command = mock.Mock()
    monkeypatch.setattr(agent, "_command", command)
    passphrase = bytearray(b"not-in-the-command")

    agent.preset_passphrase(
        "custom-gpg", tmp_path, ["KEYGRIP", "NONCE"], passphrase
    )

    agent._connect.assert_called_once_with("custom-gpg", tmp_path)
    command.assert_has_calls([
        mock.call(
            sock,
            b"PRESET_PASSPHRASE KEYGRIP -1 6e6f742d696e2d7468652d636f6d6d616e64",
            confidential=True,
        ),
        mock.call(
            sock,
            b"PRESET_PASSPHRASE NONCE -1 6e6f742d696e2d7468652d636f6d6d616e64",
            confidential=True,
        ),
    ])


def test_connect_closes_socket_when_setup_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(agent.gpgtools, "companion", lambda *_: "/custom/gpgconf")
    run = mock.Mock(side_effect=[mock.Mock(stdout=b"/tmp/agent.sock\n"), mock.Mock()])
    monkeypatch.setattr(agent.subprocess, "run", run)
    sock = mock.Mock()
    monkeypatch.setattr(agent.socket, "socket", mock.Mock(return_value=sock))
    monkeypatch.setattr(agent.keyring, "recvline", lambda _: None)

    with pytest.raises(OSError, match="invalid gpg-agent greeting"):
        agent._connect("custom-gpg", tmp_path)

    sock.close.assert_called_once_with()
    assert run.call_args_list[1].args[0] == [
        "/custom/gpgconf", "--launch", "gpg-agent",
    ]


def test_signer_opens_and_closes_connection_for_each_signature(monkeypatch, tmp_path):
    fingerprint = "F" * 40
    monkeypatch.setattr(agent.keyrings, "metadata", lambda *_args, **_kwargs: [{
        "fingerprint": fingerprint, "keygrip": "KEYGRIP", "subkey_info": {},
    }])
    connection = mock.MagicMock()
    sock = connection.__enter__.return_value
    connect = mock.Mock(return_value=connection)
    monkeypatch.setattr(agent, "_connect", connect)
    command = mock.Mock(side_effect=[b"", b"", b"", b"", b"raw-signature"])
    monkeypatch.setattr(agent, "_command", command)
    monkeypatch.setattr(agent.keyring, "parse", lambda _: (b"parsed", b""))
    monkeypatch.setattr(agent.keyring, "parse_sig", lambda _: "signature")

    signer = agent.signer("custom-gpg", f"{fingerprint}!", tmp_path)
    assert not connect.called
    assert signer(b"\0" * 32) == "signature"

    connect.assert_called_once_with("custom-gpg", tmp_path)
    connection.__exit__.assert_called_once()
    assert command.call_args_list[-1] == mock.call(sock, "PKSIGN")
