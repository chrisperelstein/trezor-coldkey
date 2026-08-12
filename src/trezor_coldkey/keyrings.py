"""Resolve and synchronize the regular and Trezor GnuPG homes."""

import os
import subprocess
import urllib.parse
from pathlib import Path

import gnupg

TREZOR_HOME_ENV = "TREZOR_GNUPGHOME"


def trezor_home(explicit=None):
    value = explicit or os.environ.get(TREZOR_HOME_ENV) or "~/.gnupg/trezor"
    return Path(value).expanduser().resolve()


def local_home(explicit=None):
    if explicit:
        return Path(explicit).expanduser().resolve()
    if os.environ.get("GNUPGHOME"):
        return Path(os.environ["GNUPGHOME"]).expanduser().resolve()
    env = os.environ.copy()
    env.pop("GNUPGHOME", None)
    result = subprocess.run(
        ["gpgconf", "--list-dirs", "homedir"], check=True, env=env,
        stdout=subprocess.PIPE, text=True,
    )
    return Path(urllib.parse.unquote(result.stdout.strip()))


def homes(trezor=None, local=None):
    result = trezor_home(trezor), local_home(local)
    if result[0] == result[1]:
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


def export_public(gpg, home, fingerprint=None):
    command = [gpg, "--homedir", str(home), "--export"]
    if fingerprint:
        command.append(fingerprint)
    exported = subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout
    if not exported:
        target = repr(fingerprint) if fingerprint else "public certificates"
        raise KeyError(f"{target} not found in {home}")
    return exported


def public_state(gpg, home):
    """Return the complete public keyring serialization, including empty state."""
    return subprocess.run(
        [gpg, "--homedir", str(home), "--export"], check=True,
        stdout=subprocess.PIPE,
    ).stdout


def sync_public(gpg, source, destination, fingerprint=None):
    exported = export_public(gpg, source, fingerprint)
    import_public(gpg, destination, exported)


def import_public(gpg, destination, exported):
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    subprocess.run(
        [gpg, "--homedir", str(destination), "--import"], check=True, input=exported,
    )


def sync_both(gpg, trezor, local):
    trezor_public = public_state(gpg, trezor)
    local_public = public_state(gpg, local)
    if not trezor_public and not local_public:
        raise KeyError("both public keyrings are empty")
    if local_public:
        import_public(gpg, trezor, local_public)
    if trezor_public:
        import_public(gpg, local, trezor_public)
