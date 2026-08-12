"""Command-line interface for the two-home cold-primary workflow."""

import argparse
import functools
import io
import os
import subprocess
import sys
import time
from pathlib import Path

from libagent import util
from libagent.device import trezor, ui
from libagent.gpg import client, decode, keyring, protocol

from . import __version__, keyrings, localkey, openpgp


def _gpg():
    return keyring.get_gnupg_binary()


def _trezor_gpg():
    """Use the pinned trezor-agent from this installation, not shell PATH."""
    executable = Path(sys.executable).with_name("trezor-gpg")
    if not executable.is_file():
        raise FileNotFoundError(f"bundled trezor-gpg executable not found: {executable}")
    return str(executable)


def _homes(args):
    return keyrings.homes(args.homedir, args.local_gnupghome)


def _creation_time(value):
    if value is None:
        return int(time.time())
    try:
        timestamp = int(value)
    except ValueError as error:
        raise ValueError("creation time must be a Unix timestamp") from error
    if not 0 < timestamp < 2**32:
        raise ValueError("creation time must fit OpenPGP v4 and be later than the Unix epoch")
    return timestamp


def _primary(gpg, home, selector):
    records = keyrings.metadata(gpg, home)
    normalized = selector.replace(" ", "").upper()
    matches = [item for item in records if item["fingerprint"] == normalized]
    if not matches:
        matches = [item for item in records if selector in item["uids"]]
    if len(matches) != 1:
        raise ValueError("primary selector must match exactly one key")
    if not matches[0]["uids"]:
        raise ValueError("selected primary key has no user ID")
    return matches[0]["fingerprint"], matches[0]["uids"][0]


def init(args):
    trezor_home, local_home = _homes(args)
    trezor_gpg = _trezor_gpg()
    command = [
        trezor_gpg, "init", "--homedir", str(trezor_home),
        "--time", str(_creation_time(args.time)),
    ]
    if args.curve:
        command.extend(["--ecdsa-curve", args.curve])
    command.append(args.user_id)
    env = os.environ.copy()
    env["PATH"] = str(Path(trezor_gpg).parent) + os.pathsep + env.get("PATH", "")
    subprocess.run(command, check=True, env=env)
    fingerprint, _ = _primary(_gpg(), trezor_home, args.user_id)
    keyrings.sync_public(_gpg(), trezor_home, local_home, fingerprint)


def local_subkey(args):
    trezor_home, local_home = _homes(args)
    gpg = _gpg()
    fingerprint, user_id = _primary(gpg, trezor_home, args.primary)
    primary_bytes = keyrings.export_public(gpg, trezor_home, fingerprint)
    primary = next(packet for packet in decode.parse_packets(io.BytesIO(primary_bytes))
                   if packet["type"] == "pubkey")
    identity = client.create_identity(
        user_id=user_id, curve_name=protocol.get_curve_name_by_oid(primary["curve_oid"])
    )
    trezor.Trezor.ui = ui.UI(device_type=trezor.Trezor, config=vars(args))
    hardware = client.Client(device=trezor.Trezor())
    hardware_signer = functools.partial(hardware.sign, identity=identity)
    flags = {"sign": 2, "encrypt": 12, "auth": 32}[args.usage]
    with localkey.generate(gpg, args.usage, args.algorithm, args.pinentry_program) as generated:
        public, reverse_signer, private = generated
        certificate = openpgp.bind_subkey(
            primary_bytes, public, hardware_signer, flags, reverse_signer, args.expire
        )
        destination = local_home / "private-keys-v1.d" / private.name
        subprocess.run([gpg, "--homedir", str(local_home), "--import"],
                       check=True, input=certificate)
        localkey.install_private(private, destination)
        if not localkey.secret_key_available(gpg, local_home, public.fingerprint()):
            destination.unlink()
            raise ValueError(
                "the configured GnuPG agent does not expose the installed local subkey"
            )
        subprocess.run([gpg, "--homedir", str(trezor_home), "--import"],
                       check=True, input=certificate)
        print(f"algorithm: {public.algorithm}")
        print(f"fingerprint: {util.hexlify(public.fingerprint())}")


def run_gpg(args):
    if not args.gpg_arguments:
        raise ValueError("gpg requires GnuPG arguments")
    gpg = _gpg()
    trezor_home = keyrings.trezor_home(args.homedir)
    before = keyrings.public_state(gpg, trezor_home)
    try:
        result = subprocess.run(
            [gpg, "--homedir", str(trezor_home)] + args.gpg_arguments, check=True
        )
    finally:
        if keyrings.public_state(gpg, trezor_home) != before:
            print(
                "Trezor public keyring changed; run `trezor-coldkey sync` "+
                "to update the regular GnuPG home.",
                file=sys.stderr,
            )
    return result.returncode


def sync(args):
    trezor_home, local_home = _homes(args)
    keyrings.sync_both(_gpg(), trezor_home, local_home)


def parser():
    result = argparse.ArgumentParser()
    result.add_argument("--version", action="version", version=__version__)
    result.add_argument("--homedir", help="Trezor administration home")
    result.add_argument("--local-gnupghome", help="regular GnuPG home")
    commands = result.add_subparsers(required=True)
    command = commands.add_parser("init")
    command.add_argument("user_id")
    command.add_argument("--time")
    command.add_argument("--curve")
    command.set_defaults(function=init)
    command = commands.add_parser("local-subkey")
    command.add_argument("primary")
    command.add_argument("--usage", choices=["sign", "encrypt", "auth"], default="sign")
    command.add_argument("--algorithm")
    command.add_argument("--expire", type=localkey.expiration, default=0)
    command.add_argument("--pinentry-program")
    command.set_defaults(function=local_subkey)
    command = commands.add_parser("gpg", prefix_chars="+", add_help=False)
    command.add_argument("gpg_arguments", nargs=argparse.REMAINDER)
    command.set_defaults(function=run_gpg)
    command = commands.add_parser("sync")
    command.set_defaults(function=sync)
    return result


def parse_args(argv=None):
    return parser().parse_args(argv)


def main():
    args = parse_args()
    return args.function(args)
