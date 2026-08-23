# Coldkey for Trezor

Coldkey for Trezor is a small companion to
[`trezor-agent`](https://github.com/romanz/trezor-agent) for an OpenPGP setup
with a mostly cold certification key derived by a Trezor and ordinary daily
subkeys stored locally or moved to an OpenPGP smartcard such as a YubiKey.

Coldkey for Trezor is an independent open-source project. It is not affiliated
with, endorsed by, or sponsored by Trezor Company s.r.o. Trezor is a trademark
of its respective owner.

The regular GnuPG home remains the default for daily work. A separate Trezor
administration home is used only to certify, expire, or revoke OpenPGP key
components:

```
regular GnuPG home       $GNUPGHOME or GnuPG's default
Trezor administration   $TREZOR_GNUPGHOME or ~/.gnupg/trezor
```

Daily commands remain ordinary GnuPG commands:

```
gpg --sign document
gpg --encrypt --recipient PRIMARY_FINGERPRINT document
```

Operations requiring the certification key are gated behind
`trezor-coldkey gpg`. This command operates only on the Trezor home. If its
public keyring changes, it tells you to run `trezor-coldkey sync` explicitly.

See the [GPG lifecycle guide](https://github.com/chrisperelstein/trezor-coldkey/blob/main/docs/GPG-LIFECYCLE.md)
for operating procedures and the
[design document](https://github.com/chrisperelstein/trezor-coldkey/blob/main/docs/DESIGN.md)
for implementation boundaries, security assumptions, and failure behavior.
Trezor transport, device interaction, and GPG-agent behavior are supplied by
`trezor-agent`.

## Quick start

Create the Trezor primary certificate and its recoverable encryption subkey:

```
date --date='2001-02-03T04:05:06-05:00' +%s
# 981191106
trezor-coldkey init --time 981191106 "John Doe"
```

`--time` matches upstream `trezor-gpg` and therefore takes a Unix timestamp.
Use GNU `date` to convert a recorded ISO 8601 datetime first; include its UTC
offset so it names one exact instant rather than relying on the computer's
local timezone.

Then create ordinary daily subkeys in the regular GnuPG home:

```
trezor-coldkey local-subkey --usage sign PRIMARY_FINGERPRINT
trezor-coldkey local-subkey --usage encrypt PRIMARY_FINGERPRINT
trezor-coldkey local-subkey --usage auth PRIMARY_FINGERPRINT
```

Use `trezor-coldkey gpg GPG_ARGUMENTS...` for changes
that require the cold certification key, and ordinary `gpg` for daily work.

## Project status

This is a standalone package depending on upstream `trezor-agent`.
All upstream integration is isolated behind a small set of modules so upgrades
can be tested as dependency changes rather than fork rebases. Until the Trezor
7 host-passphrase fixes are released in `libagent`, that dependency is pinned
to upstream commit
[`ca69bd4`](https://github.com/romanz/trezor-agent/commit/ca69bd41d046b2e0b8dc05e492c5c748e0699702).

This is experimental security software. Keep tested recovery material and do
not rely on a hardware token as the only copy of data needed for recovery.

## Acknowledgments

Coldkey for Trezor builds on
[`trezor-agent`](https://github.com/romanz/trezor-agent), created by Roman
Zeyde and developed with its contributors. Their work provides the Trezor
transport, deterministic key derivation, and GPG-agent integration used here.

## Install

Requirements:

- macOS or Linux with Python 3.10 or newer.
- GnuPG 2.1.11 or newer, including `gpgconf` and a working Pinentry.
- A Trezor supported by the installed `trezor` library.
- `pipx`; Git is also required while `libagent` is installed from upstream.

PyPI releases, once available, install with:

```
pipx install trezor-coldkey
```

Install from this clone during development with:

```
pipx install .
```

Or install the current GitHub version directly:

```
pipx install "git+https://github.com/chrisperelstein/trezor-coldkey.git"
```

The wheel includes `trezor-coldkey(1)` and completions for Bash, Zsh, and
Fish. pipx 1.16.4 or newer exposes the completion files in its shared-data
directory; Zsh may also need that directory added to `fpath`.

PyPI does not accept direct Git dependencies. The first PyPI release therefore
depends on an upstream `libagent` release containing the host-passphrase fixes.
