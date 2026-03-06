"""
Tests for HAMT parsing utilities in pylotus_rpc.util.hamt.

Unit tests use pre-encoded fixtures and do not require network access.
Integration tests (marked @pytest.mark.integration) require a live
Filecoin calibnet node reachable via the filfox.info RPC endpoint.
"""

import base64
import cbor2
import pytest

from pylotus_rpc.util.hamt import (
    cid_bytes_to_str,
    decode_varint,
    decode_fil_bigint,
    decode_id_address,
    decode_claim,
    traverse_hamt,
    decode_claims_hamt,
)
from pylotus_rpc.types.power_claim import PowerClaim


# ---------------------------------------------------------------------------
# Unit tests — no network required
# ---------------------------------------------------------------------------


class TestCidBytesToStr:
    def test_roundtrip_length(self):
        raw = bytes(range(32))
        result = cid_bytes_to_str(raw)
        assert result.startswith("b")
        assert result == result.lower()

    def test_deterministic(self):
        raw = b"\x01\x02\x03" * 10
        assert cid_bytes_to_str(raw) == cid_bytes_to_str(raw)


class TestDecodeVarint:
    def test_single_byte(self):
        assert decode_varint(b"\x01") == 1
        assert decode_varint(b"\x7f") == 127

    def test_multi_byte(self):
        # 300 encoded as varint: 0xac 0x02
        assert decode_varint(b"\xac\x02") == 300

    def test_zero(self):
        assert decode_varint(b"\x00") == 0

    def test_unterminated_raises(self):
        with pytest.raises(ValueError, match="Unterminated varint"):
            decode_varint(b"\x80\x80\x80")


class TestDecodeFilBigint:
    def test_empty_is_zero(self):
        assert decode_fil_bigint(b"") == 0

    def test_positive(self):
        # sign=0x00, magnitude=1 big-endian
        assert decode_fil_bigint(b"\x00\x01") == 1

    def test_negative(self):
        # sign=0x01, magnitude=1 big-endian
        assert decode_fil_bigint(b"\x01\x01") == -1

    def test_large_positive(self):
        # 256 = 0x0100 big-endian, sign positive
        assert decode_fil_bigint(b"\x00\x01\x00") == 256

    def test_zero_magnitude(self):
        assert decode_fil_bigint(b"\x00") == 0


class TestDecodeIdAddress:
    def test_miner_t01000(self):
        # protocol=0x00, id=1000 as varint: 0xe8 0x07
        addr_bytes = b"\x00\xe8\x07"
        assert decode_id_address(addr_bytes) == "t01000"

    def test_miner_t01(self):
        addr_bytes = b"\x00\x01"
        assert decode_id_address(addr_bytes) == "t01"

    def test_wrong_protocol_raises(self):
        with pytest.raises(ValueError, match="Expected ID address"):
            decode_id_address(b"\x01\x01")


class TestDecodeClaim:
    def _make_bigint(self, value: int) -> bytes:
        if value == 0:
            return b""
        n_bytes = (value.bit_length() + 7) // 8
        return b"\x00" + value.to_bytes(n_bytes, "big")

    def test_v9_three_field_claim(self):
        # [seal_proof_type, raw_byte_power, quality_adj_power]
        raw_power = 1 << 30  # 1 GiB
        qap = 8 << 30  # 8 GiB (10x verified deal multiplier)
        encoded = cbor2.dumps([3, self._make_bigint(raw_power), self._make_bigint(qap)])
        r, q = decode_claim(encoded)
        assert r == raw_power
        assert q == qap

    def test_older_two_field_claim(self):
        raw_power = 512 << 20  # 512 MiB
        qap = 512 << 20
        encoded = cbor2.dumps([self._make_bigint(raw_power), self._make_bigint(qap)])
        r, q = decode_claim(encoded)
        assert r == raw_power
        assert q == qap

    def test_zero_power(self):
        encoded = cbor2.dumps([3, b"", b""])
        r, q = decode_claim(encoded)
        assert r == 0
        assert q == 0


class TestTraverseHamt:
    """
    Build a minimal two-level HAMT and verify traverse_hamt returns the leaves.

    go-hamt-ipld v3 node structure: [bitfield_bytes, pointers]
    where each pointer is either:
      - CBORTag(42, b"\x00" + cid_bytes)  — link to child node
      - [[key, value], ...]               — bucket of key/value pairs
    """

    def _make_leaf_node(self, kvs: list[tuple[bytes, bytes]]) -> bytes:
        """Encode a HAMT leaf node containing only buckets (no child links)."""
        bitfield = b"\x00" * 32
        buckets = [[[k, v] for k, v in kvs]]
        return cbor2.dumps([bitfield, buckets])

    def test_single_node_single_entry(self):
        key = b"\x00\x01"   # t01
        value = cbor2.dumps([3, b"\x00\x01", b"\x00\x08"])  # raw=1, qap=8
        node_bytes = self._make_leaf_node([(key, value)])
        root_cid = "bafyroot"
        cache = {root_cid: node_bytes}
        results = traverse_hamt(root_cid, cache)
        assert len(results) == 1
        assert results[0][0] == key

    def test_missing_cid_raises(self):
        root_cid = "bafymissing"
        with pytest.raises(KeyError):
            traverse_hamt(root_cid, {})


class TestDecodeClaimsHamt:
    def _make_bigint(self, value: int) -> bytes:
        if value == 0:
            return b""
        n_bytes = (value.bit_length() + 7) // 8
        return b"\x00" + value.to_bytes(n_bytes, "big")

    def test_decode_single_miner(self):
        # miner t01000, raw=1 GiB, qap=8 GiB
        miner_addr = b"\x00\xe8\x07"   # t01000
        raw_power = 1 << 30
        qap = 8 << 30
        claim = cbor2.dumps([3, self._make_bigint(raw_power), self._make_bigint(qap)])

        bitfield = b"\x00" * 32
        node_bytes = cbor2.dumps([bitfield, [[[miner_addr, claim]]]])
        root_cid = "bafyroot"
        cache = {root_cid: node_bytes}

        claims = decode_claims_hamt(root_cid, cache)
        assert len(claims) == 1
        assert claims[0] == PowerClaim(
            miner_id="t01000",
            raw_byte_power=raw_power,
            quality_adj_power=qap,
        )


# ---------------------------------------------------------------------------
# Integration tests — require live calibnet node
# ---------------------------------------------------------------------------


@pytest.fixture
def calibnet_connector():
    from pylotus_rpc.http_json_rpc_connector import HttpJsonRpcConnector
    return HttpJsonRpcConnector(host="https://calibration.filfox.info/rpc/v1")


@pytest.mark.integration
def test_decode_claims_hamt_live(calibnet_connector):
    """Fetch the live Claims HAMT from calibnet and verify we get sensible results."""
    import datetime
    from pylotus_rpc.methods.chain import _head, _get_tipset_by_height, _read_obj_bytes
    from pylotus_rpc.methods.state import _read_state

    POWER_ACTOR_ADDR = "t04"
    EPOCH_DURATION_SECONDS = 30

    # Pin to the floored hour to stay within the public node's lookback limit
    now = datetime.datetime.now(datetime.timezone.utc)
    floored = now.replace(minute=0, second=0, microsecond=0)

    head = _head(calibnet_connector)
    genesis_ts = head.blocks[0].timestamp - head.height * EPOCH_DURATION_SECONDS
    epoch = int((floored.timestamp() - genesis_ts) / EPOCH_DURATION_SECONDS)

    tipset = _get_tipset_by_height(calibnet_connector, epoch)
    actor_state = _read_state(calibnet_connector, POWER_ACTOR_ADDR, tipset)
    root_cid = actor_state.state["Claims"]["/"]

    # Fetch all HAMT blocks
    cache: dict[str, bytes] = {}
    stack = [root_cid]
    while stack:
        cid = stack.pop()
        if cid in cache:
            continue
        block = _read_obj_bytes(calibnet_connector, cid)
        cache[cid] = block
        node = cbor2.loads(block)
        from cbor2 import CBORTag
        for ptr in node[1]:
            if isinstance(ptr, CBORTag) and ptr.tag == 42:
                from pylotus_rpc.util.hamt import cid_bytes_to_str
                child_cid = cid_bytes_to_str(ptr.value[1:])
                if child_cid not in cache:
                    stack.append(child_cid)

    claims = decode_claims_hamt(root_cid, cache)

    assert len(claims) > 0, "Expected at least one miner with power"
    for claim in claims:
        assert claim.miner_id.startswith("t0")
        assert claim.raw_byte_power >= 0
        assert claim.quality_adj_power >= 0
