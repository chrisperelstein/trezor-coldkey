"""Small OpenPGP binding extension over trezor-agent's packet primitives."""

import io

from libagent.gpg import decode, protocol


def bind_subkey(primary_bytes, subkey, primary_signer, flags, *,
                subkey_signer=None, expiration=0):
    """Append a public subkey and its binding signature."""
    if flags & 2 and subkey_signer is None:
        raise ValueError("a signing subkey requires its own back-signer")
    primary, _user_id, _selfsig = list(decode.parse_packets(io.BytesIO(primary_bytes)))[:3]
    to_sign = primary["_to_hash"] + subkey.data_to_hash()
    embedded = None
    if flags & 2:
        embedded = protocol.make_signature(
            signer_func=subkey_signer,
            data_to_sign=to_sign,
            public_algo=subkey.algo_id,
            sig_type=0x19,
            hashed_subpackets=[protocol.subpacket_time(subkey.created)],
            unhashed_subpackets=[protocol.subpacket(16, subkey.key_id())],
        )
    hashed = [
        protocol.subpacket_time(subkey.created),
        protocol.subpacket_byte(0x1B, flags),
    ]
    if expiration:
        hashed.append(protocol.subpacket_long(9, expiration))
    unhashed = [protocol.subpacket(16, primary["key_id"])]
    if embedded:
        unhashed.append(protocol.subpacket(32, embedded))
    unhashed.append(protocol.CUSTOM_SUBPACKET)
    signature = protocol.make_signature(
        signer_func=primary_signer,
        data_to_sign=to_sign,
        public_algo=primary["algo"],
        sig_type=0x18,
        hashed_subpackets=hashed,
        unhashed_subpackets=unhashed,
    )
    return primary_bytes + protocol.packet(14, subkey.data()) + protocol.packet(2, signature)
