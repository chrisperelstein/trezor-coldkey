"""Minimal client for asking a regular gpg-agent to sign a digest."""

import binascii
import os
import socket
import subprocess
import sys

from libagent.gpg import keyring

from . import gpgtools, keyrings


def _command(sock, command, confidential=False):
    message = command.encode("ascii") if isinstance(command, str) else command
    keyring.sendline(sock, message, confidential=confidential)
    data = []
    while True:
        line = keyring.recvline(sock)
        if line is None:
            detail = "a confidential command" if confidential else repr(command)
            raise OSError(f"gpg-agent closed during {detail}")
        if line.startswith(b"D "):
            data.append(keyring.unescape(line[2:]))
        elif line.startswith(b"OK"):
            return b"".join(data)
        elif line.startswith(b"ERR"):
            raise OSError(line.decode(errors="replace"))


def _connect(gpg, homedir):
    env = dict(os.environ, GNUPGHOME=str(homedir))
    gpgconf = gpgtools.companion(gpg, "gpgconf")
    socket_path = subprocess.run(
        [gpgconf, "--list-dirs", "agent-socket"], check=True, env=env,
        stdout=subprocess.PIPE,
    ).stdout.strip()
    subprocess.run(
        [gpgconf, "--launch", "gpg-agent"], check=True, env=env,
        stdout=subprocess.DEVNULL,
    )
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(socket_path)
        greeting = keyring.recvline(sock)
        if not greeting or not greeting.startswith(b"OK"):
            raise OSError(f"invalid gpg-agent greeting: {greeting!r}")
        if os.environ.get("DISPLAY"):
            _command(sock, f"OPTION display={os.environ['DISPLAY']}")
        try:
            ttyname = os.ttyname(sys.stdin.fileno())
        except OSError:
            ttyname = None
        if ttyname:
            _command(sock, f"OPTION ttyname={ttyname}")
        return sock
    except BaseException:
        sock.close()
        raise


def change_passphrase(gpg, homedir, keygrip, cache_nonce):
    """Change one key's passphrase using a cached old passphrase."""
    with _connect(gpg, homedir) as sock:
        _command(sock, "SETKEYDESC Coldkey for Trezor local subkey")
        _command(sock, f"PASSWD --preset --cache-nonce={cache_nonce} {keygrip}")


def preset_passphrase(gpg, homedir, cache_ids, passphrase):
    """Seed the isolated agent cache with the temporary passphrase."""
    with _connect(gpg, homedir) as sock:
        for cache_id in cache_ids:
            command = (
                f"PRESET_PASSPHRASE {cache_id} -1 ".encode("ascii")
                + binascii.hexlify(passphrase)
            )
            _command(sock, command, confidential=True)


def signer(gpg, selector, homedir):
    keys = keyrings.metadata(gpg, homedir, secret=True, selector=selector)
    records = list(keyrings.key_records(keys))
    target = selector.rstrip("!").replace(" ", "").upper()
    selected = [record for record in records if record.get("fingerprint") == target]
    if not selected or not selected[0].get("keygrip"):
        raise KeyError(f"keygrip not found for {selector}")

    def sign(digest):
        with _connect(gpg, homedir) as sock:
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
