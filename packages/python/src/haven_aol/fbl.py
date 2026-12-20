"""Haven-AOL Flexible Byte Layout (FBL) — Python SDK surface.

FBL (https://ipld.io/specs/advanced-data-layouts/fbl/spec/) lets one root
CID cover a file of any size: a root ``NestedByteList`` of
``[length, link]`` entries, each link pointing at another
``FlexibleByteLayout`` stored in its own Filecoin piece. This module is
the pure layout layer shared with the TypeScript SDK; it never sees a
filesystem, a PieceCID, a Synapse client, or a key — CIDs are opaque
bytes here.

Surface:

  * ``LEAF_SIZE_BYTES`` / ``FANOUT`` / ``MAX_DEPTH`` / ``MAX_LEAVES``
  * ``FBL_LAYOUT_ID``                      — ``"fbl-v1"`` signalling tag
  * ``plan_leaves``                        — ``(offset, length)`` per leaf
  * ``encode_root``                        — FBL blocks + root CID
  * ``FblReader``                          — ``size()`` / ``read_at()``
  * ``FblError`` + ``FblLengthMismatch`` / ``FblDepthExceeded`` /
    ``FblTooManyLeaves`` / ``FblInvalidNode``

Design notes:

* Stdlib only. DAG-CBOR is hand-rolled below (ints, byte strings, lists,
  tag-42 links; shortest-form only, non-canonical input rejected).
* Encryption order is encrypt-then-slice (consumer-side): FBL lengths
  are stored-byte lengths. ``LEAF_SIZE_BYTES`` is 32 FEE STREAM strides
  (260,096 x 32) so an encrypted leaf never splits a chunk; it is an
  encoder parameter, never baked into the reader.
* **Length is not secure** (FBL spec): a malicious encoder can declare
  any length. Declared lengths never drive quota, billing, buffer
  allocation, or piece-size accounting; every fetched leaf is checked
  against its declared length and any mismatch raises.
* The reader contract is whole-leaf fetch via the consumer-supplied
  ``fetch_block(cid) -> bytes``; sub-leaf range support is never
  required. The reader accepts every schema form (bare bytes, a single
  link, inline bytes entries), not only what the v1 encoder emits.
"""

from __future__ import annotations

import hashlib
from typing import Callable, List, Sequence, Tuple

# ── Constants ──────────────────────────────────────────────────────

#: Default leaf size: 32 FEE STREAM strides (260,096 x 32).
LEAF_SIZE_BYTES: int = 8_323_072

#: Max entries per NestedByteList node.
FANOUT: int = 1024

#: Reader hard limit on tree depth (links and nested lists).
MAX_DEPTH: int = 10

#: Reader hard limit on leaf count (tree-bomb guard).
MAX_LEAVES: int = 1_000_000

#: Layout signalling tag consumers record alongside the root CID.
FBL_LAYOUT_ID: str = "fbl-v1"

_CODEC_RAW = 0x55
_CODEC_DAG_CBOR = 0x71
_HASH_SHA2_256 = 0x12


# ── Exceptions ─────────────────────────────────────────────────────

class FblError(ValueError):
    """Base for all FBL failures (a ValueError for caller convenience)."""


class FblLengthMismatch(FblError):
    """A fetched leaf/node length differs from its declared length."""


class FblDepthExceeded(FblError):
    """Tree nesting exceeds MAX_DEPTH."""


class FblTooManyLeaves(FblError):
    """Tree declares more than MAX_LEAVES leaves."""


class FblInvalidNode(FblError):
    """Malformed CID/CBOR/node, missing block, or out-of-range read."""


# ── Minimal deterministic DAG-CBOR ─────────────────────────────────

class _Link:
    __slots__ = ("cid",)

    def __init__(self, cid: bytes):
        self.cid = cid


def _cbor_head(major: int, value: int) -> bytes:
    if value < 0:
        raise FblInvalidNode("negative CBOR head value")
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value < 0x1_0000_0000:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    if value < 0x1_0000_0000_0000_0000:
        return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")
    raise FblInvalidNode("CBOR value too large")


def _cbor_encode(value) -> bytes:
    if isinstance(value, _Link):
        return _cbor_head(6, 42) + _cbor_encode(b"\x00" + value.cid)
    if isinstance(value, bool):
        raise FblInvalidNode("booleans are not DAG-CBOR values here")
    if isinstance(value, int):
        return _cbor_head(0, value) if value >= 0 else _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        return _cbor_head(2, len(data)) + data
    if isinstance(value, (list, tuple)):
        out = bytearray(_cbor_head(4, len(value)))
        for item in value:
            out += _cbor_encode(item)
        return bytes(out)
    raise FblInvalidNode(f"unsupported CBOR value: {type(value)!r}")


def _cbor_read_head(data: bytes, pos: int):
    if pos >= len(data):
        raise FblInvalidNode("truncated CBOR")
    first = data[pos]
    pos += 1
    major, info = first >> 5, first & 0x1F
    if info < 24:
        return major, info, pos
    widths = {24: 1, 25: 2, 26: 4, 27: 8}
    if info not in widths:
        raise FblInvalidNode("non-canonical or indefinite CBOR length")
    width = widths[info]
    if pos + width > len(data):
        raise FblInvalidNode("truncated CBOR")
    value = int.from_bytes(data[pos:pos + width], "big")
    pos += width
    minimum = {24: 24, 25: 0x100, 26: 0x10000, 27: 0x1_0000_0000}[info]
    if value < minimum:
        raise FblInvalidNode("non-shortest-form CBOR integer")
    return major, value, pos


def _cbor_decode_at(data: bytes, pos: int, depth: int):
    if depth > 64:
        raise FblInvalidNode("CBOR nesting too deep")
    major, value, pos = _cbor_read_head(data, pos)
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major == 2:
        if pos + value > len(data):
            raise FblInvalidNode("truncated CBOR byte string")
        return data[pos:pos + value], pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = _cbor_decode_at(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 6:
        if value != 42:
            raise FblInvalidNode(f"unsupported CBOR tag {value}")
        raw, pos = _cbor_decode_at(data, pos, depth + 1)
        if not isinstance(raw, bytes) or not raw.startswith(b"\x00") or len(raw) < 2:
            raise FblInvalidNode("malformed tag-42 link")
        return _Link(raw[1:]), pos
    raise FblInvalidNode(f"unsupported CBOR major type {major}")


def _cbor_decode(data: bytes):
    if not isinstance(data, (bytes, bytearray)):
        raise FblInvalidNode("block is not bytes")
    value, pos = _cbor_decode_at(bytes(data), 0, 0)
    if pos != len(data):
        raise FblInvalidNode("trailing bytes after CBOR value")
    return value


# ── CIDs ───────────────────────────────────────────────────────────

def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(data: bytes, pos: int):
    result, shift = 0, 0
    while True:
        if pos >= len(data) or shift > 63:
            raise FblInvalidNode("malformed CID varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _make_cid(codec: int, block: bytes) -> bytes:
    digest = hashlib.sha256(block).digest()
    return (
        _encode_varint(1) + _encode_varint(codec)
        + _encode_varint(_HASH_SHA2_256) + _encode_varint(len(digest)) + digest
    )


def _parse_cid(cid: bytes) -> int:
    """Return the codec of a CIDv1 sha2-256 CID, or raise FblInvalidNode."""
    if not isinstance(cid, (bytes, bytearray)) or not cid:
        raise FblInvalidNode("CID is not bytes")
    data = bytes(cid)
    pos = 0
    version, pos = _decode_varint(data, pos)
    if version != 1:
        raise FblInvalidNode("CID version is not 1")
    codec, pos = _decode_varint(data, pos)
    hash_type, pos = _decode_varint(data, pos)
    if hash_type != _HASH_SHA2_256:
        raise FblInvalidNode("CID hash is not sha2-256")
    digest_len, pos = _decode_varint(data, pos)
    if digest_len != 32 or pos + digest_len != len(data):
        raise FblInvalidNode("malformed CID digest")
    return codec


def _raw_leaf_cid(data: bytes) -> bytes:
    return _make_cid(_CODEC_RAW, bytes(data))


# ── Encoder ────────────────────────────────────────────────────────

def plan_leaves(total_bytes: int, leaf_size: int = LEAF_SIZE_BYTES) -> List[Tuple[int, int]]:
    """Split ``total_bytes`` into ``(offset, length)`` leaf spans.

    A single-leaf total returns one entry; the caller then skips FBL.
    Raises ValueError on non-positive totals or leaf sizes.
    """
    if isinstance(total_bytes, bool) or not isinstance(total_bytes, int):
        raise ValueError("total_bytes must be an int")
    if isinstance(leaf_size, bool) or not isinstance(leaf_size, int):
        raise ValueError("leaf_size must be an int")
    if total_bytes <= 0:
        raise ValueError("total_bytes must be positive")
    if leaf_size <= 0:
        raise ValueError("leaf_size must be positive")
    spans = []
    offset = 0
    while offset < total_bytes:
        length = min(leaf_size, total_bytes - offset)
        spans.append((offset, length))
        offset += length
    return spans


def encode_root(leaves: Sequence[Tuple[int, bytes]]) -> Tuple[bytes, List[Tuple[bytes, bytes]]]:
    """Encode ``(length, leaf_cid_bytes)`` leaves into an FBL tree.

    Returns ``(root_cid_bytes, blocks)`` with every FBL block (root +
    intermediates) as ``(cid_bytes, dag_cbor_bytes)``, bottom-up. A
    single leaf is a passthrough: root == leaf CID, no blocks.
    """
    entries = []
    for item in leaves:
        try:
            length, cid = item
        except (TypeError, ValueError) as exc:
            raise ValueError("leaves must be (length, cid_bytes) pairs") from exc
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValueError("leaf length must be a non-negative int")
        _parse_cid(cid)
        entries.append((length, bytes(cid)))
    if not entries:
        raise ValueError("at least one leaf is required")
    if len(entries) == 1:
        return entries[0][1], []

    blocks: List[Tuple[bytes, bytes]] = []
    level = entries
    while len(level) > 1:
        next_level = []
        for start in range(0, len(level), FANOUT):
            chunk = level[start:start + FANOUT]
            node = [[length, _Link(cid)] for length, cid in chunk]
            block = _cbor_encode(node)
            cid = _make_cid(_CODEC_DAG_CBOR, block)
            blocks.append((cid, block))
            next_level.append((sum(length for length, _ in chunk), cid))
        level = next_level
    return level[0][1], blocks


# ── Reader ─────────────────────────────────────────────────────────

class _Segment:
    __slots__ = ("length", "cid", "inline")

    def __init__(self, length, cid=None, inline=None):
        self.length = length  # int, or None for an undeclared root leaf
        self.cid = cid
        self.inline = inline


class FblReader:
    """Range reader over an FBL tree, shaped as haven-cli's RangeSource.

    ``fetch_block(cid_bytes) -> bytes`` is supplied by the consumer
    (whole-leaf fetch; sub-leaf ranges are never required). Fetched
    intermediate nodes are cached per instance; leaf bytes are not
    cached beyond the current read.
    """

    def __init__(self, root_cid: bytes, fetch_block: Callable[[bytes], bytes]):
        _parse_cid(root_cid)
        if not callable(fetch_block):
            raise ValueError("fetch_block must be callable")
        self._root = bytes(root_cid)
        self._fetch_block = fetch_block
        self._node_cache: dict = {}
        self._segments = None

    # -- fetching ---------------------------------------------------

    def _fetch(self, cid: bytes, *, node: bool) -> bytes:
        if node and cid in self._node_cache:
            return self._node_cache[cid]
        try:
            data = self._fetch_block(cid)
        except FblError:
            raise
        except Exception as exc:
            raise FblInvalidNode(f"fetch_block failed for CID: {exc}") from exc
        if not isinstance(data, (bytes, bytearray)):
            raise FblInvalidNode("fetch_block returned non-bytes")
        data = bytes(data)
        if node:
            self._node_cache[cid] = data
        return data

    # -- flattening ---------------------------------------------------

    def _flatten_cid(self, cid: bytes, depth: int, declared):
        if depth > MAX_DEPTH:
            raise FblDepthExceeded(f"tree deeper than MAX_DEPTH={MAX_DEPTH}")
        codec = _parse_cid(cid)
        if codec == _CODEC_RAW:
            return [_Segment(declared, cid=cid)]
        if codec != _CODEC_DAG_CBOR:
            raise FblInvalidNode(f"unsupported CID codec 0x{codec:x}")
        value = _cbor_decode(self._fetch(cid, node=True))
        return self._flatten_value(value, depth, declared, from_cid=True)

    def _flatten_value(self, value, depth: int, declared, *, from_cid: bool = False):
        if depth > MAX_DEPTH:
            raise FblDepthExceeded(f"tree deeper than MAX_DEPTH={MAX_DEPTH}")
        if isinstance(value, bytes):
            if declared is not None and len(value) != declared:
                raise FblLengthMismatch(
                    f"inline bytes length {len(value)} != declared {declared}")
            return [_Segment(len(value), inline=value)]
        if isinstance(value, _Link):
            return self._flatten_cid(value.cid, depth + 1, declared)
        if isinstance(value, list):
            segments: List[_Segment] = []
            for element in value:
                segments.extend(self._flatten_nested_byte(element, depth))
            if declared is not None:
                known = [s.length for s in segments]
                if any(n is None for n in known) or sum(known) != declared:
                    raise FblLengthMismatch(
                        f"node length sum {known} != declared {declared}")
            return segments
        raise FblInvalidNode(f"invalid FBL node value: {type(value)!r}")

    def _flatten_nested_byte(self, element, depth: int):
        if isinstance(element, bytes):
            return [_Segment(len(element), inline=element)]
        if isinstance(element, list):
            if len(element) != 2:
                raise FblInvalidNode("NestedFBL entry must be [length, part]")
            length, part = element
            if isinstance(length, bool) or not isinstance(length, int):
                raise FblInvalidNode("NestedFBL length is not an int")
            if length < 0:
                raise FblLengthMismatch(f"negative declared length {length}")
            return self._flatten_value(part, depth + 1, length)
        raise FblInvalidNode("NestedByte must be bytes or [length, part]")

    def _load_segments(self) -> List[_Segment]:
        if self._segments is not None:
            return self._segments
        segments = self._flatten_cid(self._root, 0, None)
        if len(segments) > MAX_LEAVES:
            raise FblTooManyLeaves(f"tree has more than MAX_LEAVES={MAX_LEAVES} leaves")
        self._segments = segments
        return segments

    # -- RangeSource surface -------------------------------------------

    def size(self) -> int:
        """Declared total length (sum of root-level declared lengths).

        WARNING (FBL spec, "length is not secure"): this is a hint
        verified leaf-by-leaf on read. Never use it for quota, billing,
        buffer allocation, or piece-size accounting — use actual piece
        sizes for those.
        """
        total = 0
        for seg in self._load_segments():
            if seg.length is None:
                seg.length = len(self._fetch_leaf(seg))
            total += seg.length
        return total

    def _fetch_leaf(self, seg: _Segment) -> bytes:
        data = self._fetch(seg.cid, node=False)
        if seg.length is not None and len(data) != seg.length:
            raise FblLengthMismatch(
                f"leaf length {len(data)} != declared {seg.length}")
        return data

    def read_at(self, offset: int, length: int) -> bytes:
        """Return exactly ``length`` bytes at ``offset``.

        Out-of-range or short reads raise; nothing is ever padded.
        """
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise FblInvalidNode("offset must be a non-negative int")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise FblInvalidNode("length must be a non-negative int")
        if length == 0:
            return b""
        total = self.size()
        if offset + length > total:
            raise FblInvalidNode(
                f"read [{offset}, {offset + length}) exceeds size {total}")
        out = bytearray()
        pos = 0
        end = offset + length
        for seg in self._load_segments():
            seg_end = pos + seg.length
            if seg_end <= offset:
                pos = seg_end
                continue
            if pos >= end:
                break
            lo = max(offset - pos, 0)
            hi = min(end - pos, seg.length)
            if seg.inline is not None:
                out += seg.inline[lo:hi]
            else:
                out += self._fetch_leaf(seg)[lo:hi]
            pos = seg_end
        if len(out) != length:
            raise FblLengthMismatch(f"short read: wanted {length}, got {len(out)}")
        return bytes(out)
