"""Generate a regular-agent private key and expose its OpenPGP public packet."""

import hashlib
import io
import os
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from libagent import util
from libagent.gpg import keyring

from . import agent, gpgtools, keyrings


def expiration(value):
    value = value.lower()
    if value in {"0", "never"}:
        return 0
    match = re.fullmatch(r"([1-9][0-9]*)([dwmy]?)", value)
    if not match:
        raise ValueError("expiration must be 0, never, or NUMBER[d|w|m|y]")
    days = {"": 1, "d": 1, "w": 7, "m": 30, "y": 365}[match.group(2)]
    result = int(match.group(1)) * days * 86400
    if result >= 2**32:
        raise ValueError("expiration is too large for OpenPGP v4")
    return result


def pinentry(explicit=None):
    candidates = [explicit, keyring.get_pinentry_binary(), "pinentry"]
    for candidate in candidates:
        if not candidate:
            continue
        resolved = shutil.which(candidate)
        if resolved is None:
            resolved = os.path.abspath(os.path.expanduser(candidate))
        if os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            return resolved
    raise FileNotFoundError("no Pinentry found; pass --pinentry-program PATH")


@dataclass
class PublicKey:
    body: bytes
    keygrip: str
    algorithm: str

    def __post_init__(self):
        if len(self.body) < 6 or self.body[0] != 4:
            raise ValueError("only OpenPGP v4 keys are supported")
        self.created = struct.unpack(">L", self.body[1:5])[0]
        self.algo_id = self.body[5]

    def data(self):
        return self.body

    def data_to_hash(self):
        return b"\x99" + util.prefix_len(">H", self.body)

    def fingerprint(self):
        # OpenPGP v4 defines this packet identifier using SHA-1.
        return hashlib.sha1(self.data_to_hash(), usedforsecurity=False).digest()

    def key_id(self):
        return self.fingerprint()[-8:]


@dataclass
class GeneratedKey:
    public: PublicKey
    signer: object
    private: Path
    gpg: str
    home: Path
    cache_nonce: str

    def set_passphrase(self):
        """Ask GnuPG to set or explicitly omit the private-key passphrase."""
        agent.change_passphrase(
            self.gpg, self.home, self.public.keygrip, self.cache_nonce
        )


def _packets(blob):
    stream = io.BytesIO(blob)
    while stream.tell() < len(blob):
        header = stream.read(1)[0]
        if not header & 0x80:
            raise ValueError("invalid OpenPGP packet")
        if header & 0x40:
            tag, first = header & 0x3F, stream.read(1)[0]
            if first < 192:
                size = first
            elif first < 224:
                size = ((first - 192) << 8) + stream.read(1)[0] + 192
            elif first == 255:
                size = struct.unpack(">L", stream.read(4))[0]
            else:
                raise ValueError("partial OpenPGP packets are unsupported")
        else:
            tag, kind = (header >> 2) & 0x0F, header & 3
            if kind == 3:
                size = len(blob) - stream.tell()
            else:
                size = int.from_bytes(stream.read((1, 2, 4)[kind]), "big")
        yield tag, stream.read(size)


@contextmanager
def generate(gpg, usage, algorithm=None, pinentry_program=None):
    key_usage = {"sign": "sign", "encrypt": "encr", "auth": "auth"}[usage]
    algorithm = algorithm or "default"
    with tempfile.TemporaryDirectory(prefix="trezor-coldkey-") as raw_home:
        home = Path(raw_home)
        home.chmod(0o700)
        (home / "gpg-agent.conf").write_text(
            "allow-preset-passphrase\n"
            "max-cache-ttl 60\n"
            f"pinentry-program {pinentry(pinentry_program)}\n",
            encoding="utf-8",
        )
        name = "Coldkey for Trezor temporary local key"
        temporary_passphrase = bytearray(secrets.token_hex(32), "ascii")
        temporary_passphrase.append(ord("\n"))
        cache_nonce = "trezor-coldkey:" + secrets.token_hex(12)
        generate_command = [
            gpg, "--homedir", raw_home, "--batch", "--pinentry-mode", "loopback",
            "--passphrase-fd", "0",
        ]
        try:
            if usage == "encrypt" and not algorithm.lower().startswith("rsa"):
                subprocess.run(
                    generate_command + [
                        "--quick-generate-key", name, "ed25519", "cert", "0",
                    ],
                    check=True, input=temporary_passphrase,
                )
                listing = keyrings.metadata(gpg, raw_home, selector=name)
                primary = listing[0]["fingerprint"]
                subprocess.run(
                    generate_command + [
                        "--quick-add-key", primary, algorithm, key_usage, "0",
                    ],
                    check=True, input=temporary_passphrase,
                )
                tag = 14
            else:
                subprocess.run(
                    generate_command + [
                        "--quick-generate-key", name, algorithm, key_usage, "0",
                    ],
                    check=True, input=temporary_passphrase,
                )
                tag = 6
            listing = keyrings.metadata(gpg, raw_home, secret=True, selector=name)
            record = list(keyrings.key_records(listing))[-1]
            fingerprint, grip = record["fingerprint"], record["keygrip"]
            temporary_passphrase.pop()
            agent.preset_passphrase(
                gpg, home, [cache_nonce], temporary_passphrase
            )
            exported = subprocess.run(
                [gpg, "--homedir", raw_home, "--export", name], check=True,
                stdout=subprocess.PIPE,
            ).stdout
            body = next(
                (body for packet_tag, body in _packets(exported) if packet_tag == tag),
                None,
            )
            if body is None:
                raise ValueError("generated public-key packet not found")
            public = PublicKey(body, grip, _algorithm(record))
            signer = agent.signer(
                gpg, f"{fingerprint}!", home
            ) if usage == "sign" else None
            private = home / "private-keys-v1.d" / f"{grip.upper()}.key"
            yield GeneratedKey(public, signer, private, gpg, home, cache_nonce)
        finally:
            try:
                gpgtools.kill_agent(gpg, raw_home)
            finally:
                temporary_passphrase[:] = b"\0" * len(temporary_passphrase)


def install_private(source, destination):
    """Copy a private key with exclusive creation and restrictive permissions."""
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(source, "rb") as source_file:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as destination_file:
                descriptor = None
                shutil.copyfileobj(source_file, destination_file)
        except BaseException:
            if descriptor is not None:
                os.close(descriptor)
            destination.unlink(missing_ok=True)
            raise


def secret_key_available(gpg, home, fingerprint):
    """Ask GnuPG whether its configured agent exposes one exact secret key."""
    fingerprint = util.hexlify(fingerprint).upper()
    keys = keyrings.metadata(
        gpg, home, secret=True, selector=f"{fingerprint}!", check=False
    )
    if keys.returncode:
        return False
    return any(
        record.get("fingerprint") == fingerprint
        for record in keyrings.key_records(keys)
    )


def _algorithm(record):
    if record.get("curve"):
        return record["curve"]
    names = {1: "rsa", 2: "rsa", 3: "rsa", 16: "elgamal", 17: "dsa"}
    name = names.get(int(record["algo"]), f"OpenPGP algorithm {record['algo']}")
    return f"{name}{record['length']}" if name in {"rsa", "dsa"} else name
