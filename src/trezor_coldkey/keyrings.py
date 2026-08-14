"""Resolve and synchronize the regular and Trezor GnuPG homes."""

import os
import subprocess
import urllib.parse
from pathlib import Path

import gnupg

from . import gpgtools

TREZOR_HOME_ENV = "TREZOR_GNUPGHOME"


def trezor_home(explicit=None):
    value = explicit or os.environ.get(TREZOR_HOME_ENV) or "~/.gnupg/trezor"
    return Path(value).expanduser().resolve()


def local_home(explicit=None, gpg="gpg"):
    if explicit:
        return Path(explicit).expanduser().resolve()
    if os.environ.get("GNUPGHOME"):
        return Path(os.environ["GNUPGHOME"]).expanduser().resolve()
    env = os.environ.copy()
    env.pop("GNUPGHOME", None)
    result = subprocess.run(
        [gpgtools.companion(gpg, "gpgconf"), "--list-dirs", "homedir"],
        check=True, env=env,
        stdout=subprocess.PIPE, text=True,
    )
    return Path(urllib.parse.unquote(result.stdout.strip()))


def homes(trezor=None, local=None, gpg="gpg"):
    result = trezor_home(trezor), local_home(local, gpg)
    same = result[0] == result[1]
    if not same and result[0].exists() and result[1].exists():
        same = result[0].samefile(result[1])
    if same:
        raise ValueError("the Trezor and local GnuPG homes must differ")
    return result


def metadata(gpg, home, secret=False, selector=None, check=True):
    """Return structured key metadata from the selected GnuPG installation."""
    client = gnupg.GPG(gpgbinary=gpg, gnupghome=str(home))
    client.encoding = "utf-8"
    result = client.list_keys(secret=secret, keys=selector)
    if check and result.returncode:
        operation = "--list-secret-keys" if secret else "--list-keys"
        raise subprocess.CalledProcessError(result.returncode, [gpg, operation, selector])
    return result


def key_records(keys):
    """Yield primary and subkey records from a python-gnupg listing."""
    for primary in keys:
        yield primary
        yield from primary.get("subkey_info", {}).values()


def subkey_position(gpg, home, selector):
    """Return the primary fingerprint and one-based position of a subkey."""
    target = selector.replace(" ", "").upper()
    matches = []
    for primary in metadata(gpg, home):
        subkeys = list(primary.get("subkey_info", {}).values())
        matches.extend(
            (primary["fingerprint"], position)
            for position, subkey in enumerate(subkeys, 1)
            if subkey.get("fingerprint") == target
        )
    if len(matches) != 1:
        raise ValueError("subkey fingerprint must match exactly one subkey")
    return matches[0]


def public_state(gpg, home, fingerprint=None):
    """Serialize the public keyring or one certificate, allowing empty output."""
    command = [gpg, "--homedir", str(home), "--export"]
    if fingerprint:
        command.append(fingerprint)
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout


def export_public(gpg, home, fingerprint=None):
    exported = public_state(gpg, home, fingerprint)
    if not exported:
        target = repr(fingerprint) if fingerprint else "public certificates"
        raise KeyError(f"{target} not found in {home}")
    return exported


def sync_public(gpg, source, destination, fingerprint=None):
    exported = export_public(gpg, source, fingerprint)
    import_public(gpg, destination, exported)


def import_public(gpg, destination, exported):
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    subprocess.run(
        [gpg, "--homedir", str(destination), "--import"], check=True, input=exported,
    )


def sync_both(gpg, trezor, local, fingerprint):
    """Merge one selected public certificate between the two homes."""
    trezor_public = export_public(gpg, trezor, fingerprint)
    local_public = public_state(gpg, local, fingerprint)
    if local_public:
        import_public(gpg, trezor, local_public)
    import_public(gpg, local, trezor_public)
