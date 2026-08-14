"""Integration coverage for regular-agent daily subkeys."""

import functools
import shutil
import subprocess

import pytest
from libagent import formats, util
from libagent.device.fake_device import FakeDevice
from libagent.gpg import client, encode, protocol

from trezor_coldkey import agent, keyrings, localkey, openpgp


def _fake_primary(created):
    user_id = "Coldkey integration test"
    identity = client.create_identity(
        user_id=user_id, curve_name=formats.CURVE_NIST256
    )
    device = client.Client(FakeDevice())
    public = protocol.PublicKey(
        formats.CURVE_NIST256, created, device.pubkey(identity)
    )
    signer = functools.partial(device.sign, identity=identity)
    return encode.create_primary(user_id, public, signer), signer


def test_signing_subkey_requires_its_own_back_signer():
    with pytest.raises(ValueError, match="back-signer"):
        openpgp.bind_subkey(b"", None, None, 2)


def _generated_key(home, algorithm, usage, secondary=False):
    name = f"temporary {algorithm} {usage}"
    if secondary:
        subprocess.run(
            ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
             "--quick-generate-key", name, "ed25519", "cert", "0"],
            check=True,
        )
        primary_fingerprint = keyrings.metadata("gpg", home, selector=name)[0]["fingerprint"]
        subprocess.run(
            ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
             "--quick-add-key", primary_fingerprint, algorithm, usage, "0"],
            check=True,
        )
        packet_tag = 14
    else:
        subprocess.run(
            ["gpg", "--homedir", str(home), "--batch", "--passphrase", "",
             "--quick-generate-key", name, algorithm, usage, "0"],
            check=True,
        )
        packet_tag = 6
    listing = keyrings.metadata("gpg", home, secret=True, selector=name)
    record = list(keyrings.key_records(listing))[-1]
    fingerprint, grip = record["fingerprint"], record["keygrip"]
    exported = subprocess.run(
        ["gpg", "--homedir", str(home), "--export", name],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    body = next(body for tag, body in localkey._packets(exported) if tag == packet_tag)
    return localkey.PublicKey(body, grip, algorithm), fingerprint


def _install_private(source, destination, subkey, certificate):
    subprocess.run(
        ["gpg", "--homedir", str(destination), "--import"],
        check=True, input=certificate,
    )
    localkey.install_private(
        source / "private-keys-v1.d" / f"{subkey.keygrip.upper()}.key",
        destination / "private-keys-v1.d" / f"{subkey.keygrip.upper()}.key",
    )
    assert localkey.secret_key_available("gpg", destination, subkey.fingerprint())


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
@pytest.mark.parametrize("algorithm", ["ed25519", "rsa2048"])
def test_bound_subkey_works_with_regular_agent(gnupg_root, algorithm):
    source, destination = gnupg_root / "source", gnupg_root / "destination"
    source.mkdir(mode=0o700)
    destination.mkdir(mode=0o700)
    subkey, fingerprint = _generated_key(source, algorithm, "sign")
    reverse_signer = agent.signer("gpg", f"{fingerprint}!", source)
    primary, primary_signer = _fake_primary(subkey.created - 1)
    certificate = openpgp.bind_subkey(
        primary, subkey, primary_signer, 2,
        subkey_signer=reverse_signer, expiration=86400,
    )
    _install_private(source, destination, subkey, certificate)
    listing = subprocess.run(
        ["gpg", "--homedir", str(destination), "--with-colons", "--list-keys"],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    sub_record = next(line.split(":") for line in listing.splitlines()
                      if line.startswith("sub:"))
    assert int(sub_record[6]) == subkey.created + 86400
    signature = subprocess.run(
        ["gpg", "--homedir", str(destination), "--batch", "--yes", "--passphrase", "",
         "--local-user", f"{util.hexlify(subkey.fingerprint())}!", "--detach-sign"],
        check=True, input=b"test message", stdout=subprocess.PIPE,
    ).stdout
    assert signature


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
@pytest.mark.parametrize(("algorithm", "secondary"), [
    ("cv25519", True),
    ("rsa2048", False),
])
def test_bound_encryption_subkey_works_with_regular_agent(
        gnupg_root, algorithm, secondary):
    source, destination = gnupg_root / "source", gnupg_root / "destination"
    source.mkdir(mode=0o700)
    destination.mkdir(mode=0o700)
    subkey, _ = _generated_key(source, algorithm, "encr", secondary=secondary)
    primary, primary_signer = _fake_primary(subkey.created - 1)
    certificate = openpgp.bind_subkey(primary, subkey, primary_signer, 12)
    _install_private(source, destination, subkey, certificate)
    message = b"coldkey encryption integration test"
    encrypted = subprocess.run(
        ["gpg", "--homedir", str(destination), "--batch", "--yes",
         "--trust-model", "always", "--recipient",
         f"{util.hexlify(subkey.fingerprint())}!", "--encrypt"],
        check=True, input=message, stdout=subprocess.PIPE,
    ).stdout
    decrypted = subprocess.run(
        ["gpg", "--homedir", str(destination), "--batch", "--yes",
         "--pinentry-mode", "loopback", "--passphrase", "", "--decrypt"],
        check=True, input=encrypted, stdout=subprocess.PIPE,
    ).stdout
    assert decrypted == message


@pytest.mark.skipif(
    not shutil.which("gpg") or not shutil.which("gpgconf"),
    reason="GnuPG is not installed",
)
def test_bound_auth_subkey_is_exposed_by_regular_agent(gnupg_root):
    source, destination = gnupg_root / "source", gnupg_root / "destination"
    source.mkdir(mode=0o700)
    destination.mkdir(mode=0o700)
    subkey, _ = _generated_key(source, "ed25519", "auth")
    primary, primary_signer = _fake_primary(subkey.created - 1)
    certificate = openpgp.bind_subkey(primary, subkey, primary_signer, 32)
    _install_private(source, destination, subkey, certificate)
    listing = subprocess.run(
        ["gpg", "--homedir", str(destination), "--with-colons",
         "--list-secret-keys"],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    capabilities = [line.split(":")[11].lower() for line in listing.splitlines()
                    if line.startswith("ssb:")]
    assert capabilities and "a" in capabilities[-1]
