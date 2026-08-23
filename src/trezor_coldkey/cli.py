"""Command-line interface for the two-home cold-primary workflow."""

import argparse
import functools
import io
import os
import subprocess
import sys
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

from libagent import util
from libagent.device import trezor, ui
from libagent.gpg import client, decode, keyring, protocol

from . import __version__, gpgtools, keyrings, localkey, openpgp


def _gpg():
    return keyring.get_gnupg_binary()


def _trezor_gpg():
    """Use the pinned trezor-agent from this installation, not shell PATH."""
    executable = Path(sys.executable).with_name("trezor-gpg")
    if not executable.is_file():
        raise FileNotFoundError(f"bundled trezor-gpg executable not found: {executable}")
    return str(executable)


def _regular_agent_binary(gpgconf):
    components = subprocess.run(
        [gpgconf, "--list-components"], check=True,
        stdout=subprocess.PIPE, text=True,
    ).stdout
    for line in components.splitlines():
        name, _description, executable = line.split(":", 2)
        if name == "gpg-agent":
            return urllib.parse.unquote(executable)
    raise FileNotFoundError("gpg-agent not reported by gpgconf")


@contextmanager
def _regular_agent_command(gpg, home):
    """Build a regular-agent command and stop either agent around its use."""
    gpgconf = gpgtools.companion(gpg, "gpgconf")
    command = [
        gpg, "--homedir", str(home),
        "--agent-program", _regular_agent_binary(gpgconf),
    ]
    stop_agent = [gpgconf, "--homedir", str(home), "--kill", "gpg-agent"]
    subprocess.run(stop_agent, check=False)
    try:
        yield command
    finally:
        subprocess.run(stop_agent, check=False)


def _quiet_run(command, input_bytes=None):
    """Suppress successful GnuPG chatter but replay diagnostics on failure."""
    try:
        return subprocess.run(
            command, check=True, input=input_bytes,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as error:
        if error.stderr:
            sys.stderr.write(error.stderr.decode("utf-8", errors="replace"))
        raise


def _homes(args, gpg):
    return keyrings.homes(args.homedir, args.local_gnupghome, gpg)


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


def _primary(gpg, home, selector=None):
    records = keyrings.metadata(gpg, home)
    if selector is None:
        matches = records
    else:
        normalized = selector.replace(" ", "").upper()
        matches = [item for item in records if item["fingerprint"] == normalized]
        if not matches:
            matches = [item for item in records if selector in item["uids"]]
    if len(matches) != 1:
        raise ValueError("select exactly one primary key")
    if not matches[0]["uids"]:
        raise ValueError("selected primary key has no user ID")
    return matches[0]["fingerprint"]


def _hardware_signer(device, primary_bytes):
    """Use upstream's keygrip matching to find the Trezor identity."""
    primary = next(
        packet for packet in decode.parse_packets(io.BytesIO(primary_bytes))
        if packet["type"] == "pubkey"
    )
    primary, user_ids = decode.load_by_keygrip(primary_bytes, primary["keygrip"])
    keygrip = primary["keygrip"]
    curve = protocol.get_curve_name_by_oid(primary["curve_oid"])
    hardware = client.Client(device=device)
    for user_id in user_ids:
        identity = client.create_identity(
            user_id=user_id["value"].decode("utf-8"), curve_name=curve
        )
        public = protocol.PublicKey(
            curve_name=curve, created=primary["created"],
            verifying_key=hardware.pubkey(identity=identity),
        )
        if public.keygrip() == keygrip and public.key_id() == primary["key_id"]:
            return functools.partial(hardware.sign, identity=identity)
    raise KeyError(util.hexlify(keygrip))


def init(args):
    gpg = _gpg()
    trezor_home, local_home = _homes(args, gpg)
    if not trezor_home.exists():
        gpgtools.kill_agent(gpg, trezor_home)
    trezor_gpg = _trezor_gpg()
    creation_time = _creation_time(args.time)
    command = [
        trezor_gpg, "init", "--homedir", str(trezor_home),
        "--time", str(creation_time),
    ]
    if args.curve:
        command.extend(["--ecdsa-curve", args.curve])
    command.append(args.user_id)
    env = os.environ.copy()
    env["PATH"] = str(Path(trezor_gpg).parent) + os.pathsep + env.get("PATH", "")
    subprocess.run(command, check=True, env=env)
    fingerprint = _primary(gpg, trezor_home, args.user_id)
    print(f"creation time: {creation_time}")
    print(f"fingerprint: {fingerprint}")
    keyrings.sync_public(gpg, trezor_home, local_home, fingerprint)


def local_subkey(args):
    gpg = _gpg()
    trezor_home, local_home = _homes(args, gpg)
    fingerprint = _primary(gpg, trezor_home, args.primary)
    primary_bytes = keyrings.export_public(gpg, trezor_home, fingerprint)
    trezor.Trezor.ui = ui.UI(device_type=trezor.Trezor, config=vars(args))
    hardware_signer = _hardware_signer(trezor.Trezor(), primary_bytes)
    flags = {"sign": 2, "encrypt": 12, "auth": 32}[args.usage]
    with localkey.generate(gpg, args.usage, args.algorithm, args.pinentry_program) as generated:
        generated.set_passphrase()
        certificate = openpgp.bind_subkey(
            primary_bytes, generated.public, hardware_signer, flags,
            subkey_signer=generated.signer, expiration=args.expire,
        )
        destination = local_home / "private-keys-v1.d" / generated.private.name
        subprocess.run([gpg, "--homedir", str(local_home), "--import"],
                       check=True, input=certificate)
        localkey.install_private(generated.private, destination)
        if not localkey.secret_key_available(
                gpg, local_home, generated.public.fingerprint()):
            destination.unlink()
            raise ValueError(
                "the configured GnuPG agent does not expose the installed local subkey"
            )
        subprocess.run([gpg, "--homedir", str(trezor_home), "--import"],
                       check=True, input=certificate)
        print(f"algorithm: {generated.public.algorithm}")
        print(f"fingerprint: {util.hexlify(generated.public.fingerprint())}")


def run_gpg(args):
    if args.gpg_arguments in ([], ["-h"], ["--help"]):
        print(
            "usage: trezor-coldkey gpg GPG_ARGUMENTS...\n\n"
            "Run GnuPG against the Trezor administration home and agent.\n"
            "All remaining arguments are passed to GnuPG. If the public keyring\n"
            "changes, Coldkey tells you to run `trezor-coldkey sync`."
        )
        return 0
    gpg = _gpg()
    trezor_home = keyrings.trezor_home(args.homedir)
    restricted = ("--homedir", "--agent-program")
    if any(
            argument == option or argument.startswith(option + "=")
            for argument in args.gpg_arguments for option in restricted):
        raise ValueError("gpg cannot override the Trezor home or agent")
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


def forget_subkey(args):
    """Remove one public subkey packet from the Trezor administration home."""
    gpg = _gpg()
    home = keyrings.trezor_home(args.homedir)
    primary, position = keyrings.subkey_position(gpg, home, args.subkey)
    command = f"key {position}\ndelkey\ny\nsave\n".encode()
    with _regular_agent_command(gpg, home) as gpg_command:
        _quiet_run(
            gpg_command + [
                "--batch", "--command-fd", "0", "--edit-key", primary,
            ],
            input_bytes=command,
        )
    try:
        keyrings.subkey_position(gpg, home, args.subkey)
    except ValueError:
        pass
    else:
        raise RuntimeError("GnuPG did not remove the selected subkey")
    print(
        "Removed the public subkey from the Trezor home. A later sync can restore it.",
        file=sys.stderr,
    )


def forget_key(args):
    """Remove one public certificate from the Trezor administration home."""
    gpg = _gpg()
    home = keyrings.trezor_home(args.homedir)
    fingerprint = _primary(gpg, home, args.primary)
    if args.primary.replace(" ", "").upper() != fingerprint:
        raise ValueError("forget-key requires the full primary fingerprint")
    with _regular_agent_command(gpg, home) as gpg_command:
        _quiet_run(
            gpg_command + ["--batch", "--yes", "--delete-key", fingerprint],
        )
    try:
        _primary(gpg, home, fingerprint)
    except ValueError:
        pass
    else:
        raise RuntimeError("GnuPG did not remove the selected public key")
    print(
        "Removed the public key from the Trezor home. A later sync can restore it.",
        file=sys.stderr,
    )


def sync(args):
    gpg = _gpg()
    trezor_home, local_home = _homes(args, gpg)
    fingerprint = _primary(gpg, trezor_home, args.primary)
    keyrings.sync_both(gpg, trezor_home, local_home, fingerprint)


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
    command = commands.add_parser("forget-subkey")
    command.add_argument("subkey")
    command.set_defaults(function=forget_subkey)
    command = commands.add_parser("forget-key")
    command.add_argument("primary")
    command.set_defaults(function=forget_key)
    command = commands.add_parser("sync")
    command.add_argument("primary", nargs="?")
    command.set_defaults(function=sync)
    return result


def parse_args(argv=None):
    return parser().parse_args(argv)


def main():
    args = parse_args()
    return args.function(args)
