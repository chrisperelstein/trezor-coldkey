# Coldkey for Trezor OpenPGP lifecycle

This covers the parts specific to Coldkey for Trezor. Use the
[GnuPG key-management manual](https://gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html)
and [smartcard HOWTO](https://www.gnupg.org/howtos/card-howto/en/ch05.html)
for ordinary GnuPG operations.

## Homes and commands

```text
$GNUPGHOME or ~/.gnupg        daily keys and card stubs
$TREZOR_GNUPGHOME or          administration public keyring
  ~/.gnupg/trezor
```

Daily work uses ordinary `gpg`. Trezor-backed operations use:

```text
trezor-coldkey gpg GPG_ARGUMENTS...
```

Wrapper options come first:

```text
trezor-coldkey --homedir /alternate/trezor gpg --list-keys
```

The `gpg` command touches only the Trezor home. It warns when a public change
needs to be copied back with `trezor-coldkey sync`.

## Initialize

Use a stable UID, commonly a name without an email address:

```text
trezor-coldkey init "John Doe"
```

The default creation time is now. For a reproducible time, convert a recorded
ISO 8601 value to a Unix timestamp:

```text
date --date='2001-02-03T04:05:06-05:00' +%s
# 981191106
trezor-coldkey init --time 981191106 "John Doe"
```

Record the ISO time, timestamp, UID, curve, and whether a Trezor passphrase was
used. A meaningful date such as a birthday may help recognition, but it also
reveals personal information.

Timestamp zero is not allowed. An old epoch-zero expiration bug,
[GnuPG T4670](https://dev.gnupg.org/T4670), was fixed years ago. I later saw
a different expiration failure with a modern GnuPG version. Its cause is
unknown, but a positive timestamp avoided it.

Like upstream `trezor-gpg`, initialization creates the deterministic primary
and a Trezor encryption subkey. That encryption key is recoverable from the
same identity inputs, but it can decrypt only messages addressed to it.

After checking the fingerprint, set ownertrust if desired:

```text
printf '%s:6:\n' PRIMARY_FINGERPRINT | gpg --import-ownertrust
```

Set the primary expiration and then sync the change:

```text
trezor-coldkey gpg --quick-set-expire PRIMARY_FINGERPRINT 1y
trezor-coldkey sync
```

## Create daily subkeys

```text
trezor-coldkey local-subkey --usage sign PRIMARY_FINGERPRINT
trezor-coldkey local-subkey --usage encrypt PRIMARY_FINGERPRINT
trezor-coldkey local-subkey --usage auth PRIMARY_FINGERPRINT
```

GnuPG chooses each algorithm and the command reports what it created. Use an
override such as `--algorithm ed25519`, `cv25519`, or `rsa3072` when needed.
GnuPG invokes Pinentry to set the final local private-key passphrase;
confirming an empty passphrase leaves that subkey unprotected. Until then, the
temporary private key is protected with a random internal passphrase. For a
signing key, the final passphrase is cached briefly for its back-signature.

The preferred policy here is an expiring primary, renewed with the Trezor,
and non-expiring daily subkeys. Independent subkey expiration is optional:

```text
trezor-coldkey local-subkey --usage sign --expire 1y PRIMARY_FINGERPRINT
```

Suffixes are `d`, `w`, `m` (30 days), and `y` (365 days). `0` and `never`
mean no expiration.

Verify the result:

```text
gpg --list-secret-keys --with-subkey-fingerprint --with-keygrip
```

The primary normally appears as `sec#`; a usable local subkey appears as
`ssb`.

## Move subkeys to a card

Follow GnuPG's
[card-transfer procedure](https://www.gnupg.org/howtos/card-howto/en/ch05.html).
This project does not change `keytocard`.

- Test backups before transfer; `keytocard` leaves a card stub locally.
- Check that the card supports the algorithm and intended slot.
- Back up encryption subkeys or card loss may make old ciphertext unreadable.
- Backing up signing and authentication keys is a separate policy choice.

## Trezor administration

Sync first if the regular home has newer public data, run the GnuPG command,
then sync again if prompted:

```text
trezor-coldkey sync
trezor-coldkey gpg --edit-key PRIMARY_FINGERPRINT
trezor-coldkey sync
```

Standard commands such as `expire`, `adduid`, `revuid`, and `revkey` work
through the GnuPG editor. Publish a fresh public export after any change:

```text
gpg --armor --export PRIMARY_FINGERPRINT > public-key.asc
```

Add a replacement UID before revoking the old one. Revoke published UIDs and
subkeys rather than deleting them, since imports can restore deleted packets.

To remove an unpublished subkey packet only from the Trezor administration
home, identify it by its full fingerprint:

```text
trezor-coldkey forget-subkey SUBKEY_FINGERPRINT
```

The Trezor agent advertises every subkey in the public certificate as secret,
so ordinary GnuPG `delkey` cannot do this directly. Coldkey temporarily uses
the installed regular `gpg-agent` for this public-only edit. It does not delete
the local private subkey or revoke anything. A later sync can restore the
packet if it remains in the regular home.

Remove an unrelated public certificate imported by an older broad sync with:

```text
trezor-coldkey forget-key PRIMARY_FINGERPRINT
```

This is also public-only and reversible by importing or syncing the
certificate again.

## Lost subkeys

A lost subkey can be revoked without its private half. You need the Trezor
identity and a public certificate containing that subkey packet. Sync it into
the Trezor home, select it with `key N` in `--edit-key`, run `revkey`, save,
sync, and publish.

This works after losing a YubiKey and all secret backups. It does not recover
ciphertext encrypted to a lost encryption subkey.

## Revoke the whole key

Create a primary revocation certificate while the Trezor is available:

```text
trezor-coldkey gpg \
  --output primary-revocation.asc \
  --generate-revocation PRIMARY_FINGERPRINT
```

Store and test it offline. Import and publish it only when the whole key must
be revoked.

## Sync, publish, and recover

```text
trezor-coldkey sync
```

Sync merges one public certificate in both directions. If the Trezor home has
exactly one primary certificate, it is selected automatically. Otherwise use
`trezor-coldkey sync PRIMARY_FINGERPRINT`. Sync copies no private keys or
ownertrust. Keep current public exports: revoking a lost subkey requires its
public packet.

Test recovery before relying on it. Recreating the Trezor primary requires the
seed, passphrase context, exact UID, curve, and creation timestamp. Import the
latest public certificate afterward to restore UIDs, subkeys, expirations, and
revocations.

See upstream [`trezor-agent`](https://github.com/romanz/trezor-agent) for
unchanged device, PIN, passphrase, and transport behavior.
