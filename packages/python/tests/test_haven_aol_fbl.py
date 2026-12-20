"""FBL tests: fixture parity, round-trip, FEE alignment, streaming proof.

Fixture-driven parity against ``tests/fixtures/fbl-vectors.json``; the
TypeScript suite (``packages/typescript/src/test/fbl.test.ts``) iterates
the same vectors and must agree byte-for-byte.
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest

from haven_aol.fbl import (
    FANOUT,
    FBL_LAYOUT_ID,
    LEAF_SIZE_BYTES,
    MAX_DEPTH,
    MAX_LEAVES,
    FblDepthExceeded,
    FblError,
    FblLengthMismatch,
    FblReader,
    encode_root,
    plan_leaves,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "fbl-vectors.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text())
ERROR_TYPES = {"length-mismatch": FblLengthMismatch, "depth-exceeded": FblDepthExceeded}


def synthetic_leaf_cid(index: int) -> bytes:
    digest = hashlib.sha256(f"fbl-leaf-{index}".encode()).digest()
    return bytes([1, 0x55, 0x12, 32]) + digest


def raw_cid(data: bytes) -> bytes:
    return bytes([1, 0x55, 0x12, 32]) + hashlib.sha256(data).digest()


def synthetic_leaf_bytes(index: int, length: int) -> bytes:
    shift = (index * 31) % 256
    pattern = bytes(range(shift, 256)) + bytes(range(0, shift))
    return (pattern * (length // 256 + 1))[:length]


def expand_lengths(spec) -> list[int]:
    if "leafLengths" in spec:
        return list(spec["leafLengths"])
    lengths = [spec["leafLength"]] * spec["leafCount"]
    if "lastLeafLength" in spec:
        lengths[-1] = spec["lastLeafLength"]
    return lengths


def test_constants_match_fixture():
    c = FIXTURE["constants"]
    assert LEAF_SIZE_BYTES == c["leafSizeBytes"] == 8_323_072
    assert FANOUT == c["fanout"] == 1024
    assert MAX_DEPTH == c["maxDepth"] == 10
    assert MAX_LEAVES == c["maxLeaves"] == 1_000_000
    assert FBL_LAYOUT_ID == c["layoutId"] == "fbl-v1"


def test_fixture_encode_vectors():
    for vector in FIXTURE["vectors"]:
        if vector["kind"] != "encode":
            continue
        lengths = expand_lengths(vector["input"])
        leaves = [(n, synthetic_leaf_cid(i)) for i, n in enumerate(lengths)]
        root, blocks = encode_root(leaves)
        expected = vector["expected"]
        assert root.hex() == expected["rootCidHex"], vector["name"]
        assert [(c.hex(), b.hex()) for c, b in blocks] == [
            (b["cidHex"], b["blockHex"]) for b in expected["blocks"]
        ], vector["name"]
        assert sum(lengths) == expected["totalLength"]


def _reader_for(vector):
    if vector["kind"] == "encode":
        lengths = expand_lengths(vector["input"])
        leaves = [(n, synthetic_leaf_cid(i)) for i, n in enumerate(lengths)]
        root, blocks = encode_root(leaves)
        store = dict(blocks)
        for i, n in enumerate(lengths):
            store[synthetic_leaf_cid(i)] = synthetic_leaf_bytes(i, n)
        return FblReader(root, store.__getitem__), b"".join(
            synthetic_leaf_bytes(i, n) for i, n in enumerate(lengths)
        )
    store = {}
    for b in vector["input"]["blocks"]:
        store[bytes.fromhex(b["cidHex"])] = bytes.fromhex(b["blockHex"])
    for f in vector["input"]["fetch"]:
        store[bytes.fromhex(f["cidHex"])] = bytes.fromhex(f["dataHex"])
    return FblReader(bytes.fromhex(vector["input"]["rootCidHex"]), store.__getitem__), None


def test_fixture_reader_vectors():
    for vector in FIXTURE["vectors"]:
        reader, expected_bytes = _reader_for(vector)
        if vector["kind"] == "negative":
            with pytest.raises(ERROR_TYPES[vector["expected"]["errorCode"]]):
                reader.read_at(0, max(1, reader.size()))
        else:
            assert reader.size() == len(expected_bytes), vector["name"]
            assert reader.read_at(0, len(expected_bytes)) == expected_bytes
            if len(expected_bytes) > 3:
                assert reader.read_at(1, len(expected_bytes) - 2) == expected_bytes[1:-1]


def test_plan_leaves():
    assert plan_leaves(1) == [(0, 1)]
    assert plan_leaves(LEAF_SIZE_BYTES) == [(0, LEAF_SIZE_BYTES)]
    assert plan_leaves(LEAF_SIZE_BYTES + 1) == [(0, LEAF_SIZE_BYTES), (LEAF_SIZE_BYTES, 1)]
    assert plan_leaves(10, leaf_size=4) == [(0, 4), (4, 4), (8, 2)]
    for bad in (0, -1):
        with pytest.raises(ValueError):
            plan_leaves(bad)
    with pytest.raises(ValueError):
        plan_leaves(10, leaf_size=0)


def test_encode_root_validation():
    with pytest.raises(ValueError):
        encode_root([])
    with pytest.raises(ValueError):
        encode_root([(-1, synthetic_leaf_cid(0))])
    with pytest.raises(FblError):
        encode_root([(1, b"not-a-cid")])


def test_seeded_round_trip():
    rng = random.Random(20261220)
    for leaf_count in (2, 17, 1025):
        leaf_size = 64
        total = leaf_count * leaf_size - 13
        data = bytes(rng.randrange(256) for _ in range(total))
        spans = plan_leaves(total, leaf_size=leaf_size)
        store, leaves = {}, []
        for offset, length in spans:
            chunk = data[offset:offset + length]
            cid = raw_cid(chunk)
            store[cid] = chunk
            leaves.append((length, cid))
        root, blocks = encode_root(leaves)
        store.update(dict(blocks))
        reader = FblReader(root, store.__getitem__)
        assert reader.size() == total
        for _ in range(40):
            offset = rng.randrange(total)
            length = rng.randrange(0, total - offset + 1)
            assert reader.read_at(offset, length) == data[offset:offset + length]
        with pytest.raises(FblError):
            reader.read_at(total - 1, 2)
        with pytest.raises(FblError):
            reader.read_at(-1, 1)


def test_single_leaf_passthrough_and_bare_forms():
    data = b"hello fbl"
    cid = raw_cid(data)
    root, blocks = encode_root([(len(data), cid)])
    assert root == cid and blocks == []
    reader = FblReader(root, {cid: data}.__getitem__)
    assert reader.size() == len(data)
    assert reader.read_at(2, 3) == data[2:5]


def _dag_cid(block: bytes) -> bytes:
    return bytes([1, 0x71, 0x12, 32]) + hashlib.sha256(block).digest()


def test_reader_accepts_bare_bytes_single_link_and_inline_bytes():
    # Root block is bare Bytes (CBOR byte string "hi").
    block = b"\x42hi"
    store = {_dag_cid(block): block}
    reader = FblReader(_dag_cid(block), store.__getitem__)
    assert reader.size() == 2 and reader.read_at(0, 2) == b"hi"

    # Root block is a single link to a raw leaf.
    data = b"linked!"
    leaf = raw_cid(data)
    link_block = b"\xd8\x2a\x58\x25\x00" + leaf
    store = {_dag_cid(link_block): link_block, leaf: data}
    reader = FblReader(_dag_cid(link_block), store.__getitem__)
    assert reader.read_at(0, len(data)) == data

    # Root NestedByteList with an inline Bytes entry.
    node = b"\x81\x43abc"
    store = {_dag_cid(node): node}
    reader = FblReader(_dag_cid(node), store.__getitem__)
    assert reader.size() == 3 and reader.read_at(1, 1) == b"b"


def test_fee_alignment():
    stride = 260_096
    assert LEAF_SIZE_BYTES == 32 * stride
    for offset, _length in plan_leaves(LEAF_SIZE_BYTES * 3 + 1):
        assert offset % stride == 0


class _XorStreamStub:
    """Minimal STREAM-shaped stub: per-chunk independently keyed bytes.

    Mirrors the FEE property the design relies on (each chunk decrypts
    independently given chunk index); chunk i is XORed with a keystream
    derived from (key, i), so a mid-file range needs only its chunks.
    """

    CHUNK = 260_080

    def __init__(self, key: bytes):
        self.key = key

    def _keystream(self, index: int, n: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < n:
            out += hashlib.sha256(self.key + index.to_bytes(4, "big") + counter.to_bytes(4, "big")).digest()
            counter += 1
        return bytes(out[:n])

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray()
        for i in range(0, len(data), self.CHUNK):
            chunk = data[i:i + self.CHUNK]
            ks = self._keystream(i // self.CHUNK, len(chunk))
            out += bytes(a ^ b for a, b in zip(chunk, ks))
        return bytes(out)

    def decrypt_range(self, source, offset: int, length: int) -> bytes:
        first = offset // self.CHUNK
        start = first * self.CHUNK
        span = source.read_at(start, offset + length - start)
        out = bytearray()
        for j in range(0, len(span), self.CHUNK):
            chunk = span[j:j + self.CHUNK]
            ks = self._keystream(first + j // self.CHUNK, len(chunk))
            out += bytes(a ^ b for a, b in zip(chunk, ks))
        return bytes(out[offset - start: offset - start + length])


def test_streaming_proof_only_covering_leaves_fetched():
    rng = random.Random(7)
    plaintext = bytes(rng.randrange(256) for _ in range(100_000))
    stub = _XorStreamStub(b"phase3-stub-key")
    ciphertext = stub.encrypt(plaintext)

    store, leaves, fetched = {}, [], []
    for offset, length in plan_leaves(len(ciphertext), leaf_size=LEAF_SIZE_BYTES // 256):
        chunk = ciphertext[offset:offset + length]
        cid = raw_cid(chunk)
        store[cid] = chunk
        leaves.append((length, cid))
    root, blocks = encode_root(leaves)
    store.update(dict(blocks))

    def fetch(cid: bytes) -> bytes:
        fetched.append(cid)
        return store[cid]

    reader = FblReader(root, fetch)
    offset, length = 40_000, 5_000
    assert stub.decrypt_range(reader, offset, length) == plaintext[offset:offset + length]
    leaf_cids = {cid for _, cid in leaves}
    fetched_leaves = [c for c in fetched if c in leaf_cids]
    assert 0 < len(fetched_leaves) < len(leaves)
