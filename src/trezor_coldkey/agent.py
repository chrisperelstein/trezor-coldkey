"""Minimal client for asking a regular gpg-agent to sign a digest."""

import binascii
import os
import socket
import subprocess

from libagent.gpg import keyring

from . import keyrings


def _command(sock, command):
    keyring.sendline(sock, command.encode("ascii"))
    data = []
    while True:
        line = keyring.recvline(sock)
        if line is None:
            raise OSError(f"gpg-agent closed during {command!r}")
        if line.startswith(b"D "):
            data.append(keyring.unescape(line[2:]))
        elif line.startswith(b"OK"):
            return b"".join(data)
        elif line.startswith(b"ERR"):
            raise OSError(line.decode(errors="replace"))


def signer(gpg, selector, homedir):
    env = dict(os.environ, GNUPGHOME=str(homedir))
    socket_path = subprocess.run(
        ["gpgconf", "--list-dirs", "agent-socket"], check=True, env=env,
        stdout=subprocess.PIPE,
    ).stdout.strip()
    subprocess.run(["gpg-connect-agent", "/bye"], check=True, env=env,
                   stdout=subprocess.DEVNULL)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(socket_path)
    greeting = keyring.recvline(sock)
    if not greeting or not greeting.startswith(b"OK"):
        raise OSError(f"invalid gpg-agent greeting: {greeting!r}")
    if os.environ.get("DISPLAY"):
        _command(sock, f"OPTION display={os.environ['DISPLAY']}")
    try:
        ttyname = subprocess.run(
            ["tty"], check=True, stdout=subprocess.PIPE, text=True,
        ).stdout.strip()
    except subprocess.CalledProcessError:
        ttyname = None
    if ttyname:
        _command(sock, f"OPTION ttyname={ttyname}")
    keys = keyrings.metadata(gpg, homedir, secret=True, selector=selector)
    records = list(keyrings.key_records(keys))
    target = selector.rstrip("!").replace(" ", "").upper()
    selected = [record for record in records if record.get("fingerprint") == target]
    selected = selected or records[-1:]
    if not selected or not selected[0].get("keygrip"):
        raise KeyError(f"keygrip not found for {selector}")

    def sign(digest):
        _command(sock, "RESET")
        _command(sock, "SETKEYDESC Coldkey for Trezor temporary subkey")
        _command(sock, f"SIGKEY {selected[0]['keygrip']}")
        _command(sock, f"SETHASH 8 {binascii.hexlify(digest).decode().upper()}")
        raw = _command(sock, "PKSIGN")
        parsed, leftover = keyring.parse(raw)
        if leftover:
            raise ValueError("trailing gpg-agent signature data")
        return keyring.parse_sig(parsed)

    return sign
