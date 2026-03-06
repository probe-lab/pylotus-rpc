"""
Utilities for traversing go-hamt-ipld v3 HAMTs and decoding Filecoin power actor state.

The Filecoin power actor stores miner claims in a HAMT (Hash Array Mapped Trie)
where keys are encoded actor ID addresses and values are CBOR-encoded Claim structs.
These utilities fetch and decode that structure using raw CBOR blocks obtained via
ChainReadObj.
"""

import base64
import cbor2
from cbor2 import CBORTag

from ..types.power_claim import PowerClaim


def cid_bytes_to_str(raw: bytes) -> str:
    """Convert raw CID bytes to a base32 lowercase multibase string (CIDv1)."""
    return "b" + base64.b32encode(raw).decode().rstrip("=").lower()


def decode_varint(data: bytes) -> int:
    """Decode a protobuf-style unsigned varint from the start of data."""
    result, shift = 0, 0
    for byte in data:
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result
        shift += 7
    raise ValueError("Unterminated varint")


def decode_fil_bigint(data: bytes) -> int:
    """
    Decode a Filecoin big.Int from its binary representation.

    Format: sign byte (0x00 = positive, 0x01 = negative) followed by
    big-endian magnitude bytes. Empty bytes decodes to zero.
    """
    if not data:
        return 0
    magnitude = int.from_bytes(data[1:], "big")
    return -magnitude if data[0] == 1 else magnitude


def decode_id_address(addr_bytes: bytes) -> str:
    """
    Decode a Filecoin ID address (protocol byte 0x00) to its string form.

    Returns a string like "t0<id>" for testnet or "f0<id>" for mainnet.
    The prefix used here is "t0" (calibnet convention); callers may remap
    if needed.
    """
    if addr_bytes[0] != 0x00:
        raise ValueError(f"Expected ID address (protocol 0), got {addr_bytes[0]:#x}")
    return f"t0{decode_varint(addr_bytes[1:])}"


def decode_claim(value) -> tuple[int, int]:
    """
    Decode a power actor Claim to (raw_byte_power, quality_adj_power).

    Handles both actor versions:
      v9+:   [seal_proof_type (int), raw_byte_power (bytes), quality_adj_power (bytes)]
      older: [raw_byte_power (bytes), quality_adj_power (bytes)]
    """
    fields = cbor2.loads(value) if isinstance(value, bytes) else value
    if len(fields) == 3:
        return decode_fil_bigint(fields[1]), decode_fil_bigint(fields[2])
    return decode_fil_bigint(fields[0]), decode_fil_bigint(fields[1])


def traverse_hamt(root_cid: str, cache: dict[str, bytes]) -> list[tuple[bytes, object]]:
    """
    Recursively traverse a go-hamt-ipld v3 HAMT rooted at root_cid.

    All nodes must be present in cache (keyed by CID string). Returns a list
    of (key_bytes, value) pairs for every leaf entry in the HAMT.

    Args:
        root_cid: CID string of the HAMT root node.
        cache: Mapping of CID string -> raw CBOR block bytes.

    Returns:
        List of (key_bytes, value) pairs where key_bytes is the raw key and
        value is the decoded CBOR value (may be bytes or a decoded object
        depending on how the HAMT stores leaf values).
    """
    raw = cache[root_cid]
    node = cbor2.loads(raw)
    results = []
    for ptr in node[1]:
        if isinstance(ptr, CBORTag) and ptr.tag == 42:
            child_cid = cid_bytes_to_str(ptr.value[1:])
            results.extend(traverse_hamt(child_cid, cache))
        elif isinstance(ptr, list):
            for kv in ptr:
                results.append((bytes(kv[0]), kv[1]))
    return results


def decode_claims_hamt(root_cid: str, cache: dict[str, bytes]) -> list[PowerClaim]:
    """
    Traverse and decode the power actor Claims HAMT.

    Combines traverse_hamt with ID address and Claim decoding to produce
    a list of PowerClaim objects.

    Args:
        root_cid: CID string of the Claims HAMT root node.
        cache: Mapping of CID string -> raw CBOR block bytes.

    Returns:
        List of PowerClaim with miner_id, raw_byte_power, quality_adj_power.
    """
    claims = []
    for key_bytes, value in traverse_hamt(root_cid, cache):
        miner_id = decode_id_address(key_bytes)
        raw, qap = decode_claim(value)
        claims.append(PowerClaim(miner_id=miner_id, raw_byte_power=raw, quality_adj_power=qap))
    return claims
