/**
 * Haven-AOL Flexible Byte Layout (FBL) — TypeScript SDK surface.
 *
 * Twin of `haven_aol.fbl` (Python). One root CID covers a file of any
 * size via a recursive NestedByteList tree; this module is the pure
 * layout layer (CIDs are opaque bytes; no storage, keys, or I/O beyond
 * the consumer-supplied `fetchBlock`).
 *
 * WARNING (FBL spec, "length is not secure"): `size()` returns the
 * declared total, a hint verified leaf-by-leaf on read. Never use it
 * for quota, billing, buffer allocation, or piece-size accounting.
 */

export const LEAF_SIZE_BYTES = 8_323_072;
export const FANOUT = 1024;
export const MAX_DEPTH = 10;
export const MAX_LEAVES = 1_000_000;
export const FBL_LAYOUT_ID = "fbl-v1";

const CODEC_RAW = 0x55;
const CODEC_DAG_CBOR = 0x71;
const HASH_SHA2_256 = 0x12;

export type FblErrorCode =
  | "length-mismatch"
  | "depth-exceeded"
  | "too-many-leaves"
  | "invalid-node";

export class FblError extends Error {
  readonly code: FblErrorCode;
  constructor(code: FblErrorCode, message: string) {
    super(message);
    this.name = "FblError";
    this.code = code;
  }
}

const invalid = (m: string) => new FblError("invalid-node", m);
const mismatch = (m: string) => new FblError("length-mismatch", m);

// ── SHA-256 (WebCrypto is async; a small sync implementation keeps the
// API synchronous like the Python side. This is FIPS 180-4 SHA-256.)

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256(data: Uint8Array): Uint8Array {
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const bitLen = data.length * 8;
  const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i]);
  return out;
}

// ── CIDs ───────────────────────────────────────────────────────────

function encodeVarint(value: number): number[] {
  const out: number[] = [];
  let v = value;
  for (;;) {
    const byte = v & 0x7f;
    v = Math.floor(v / 128);
    out.push(v ? byte | 0x80 : byte);
    if (!v) return out;
  }
}

function decodeVarint(data: Uint8Array, pos: number): [number, number] {
  let result = 0, shift = 0, p = pos;
  for (;;) {
    if (p >= data.length || shift > 63) throw invalid("malformed CID varint");
    const byte = data[p++];
    result += (byte & 0x7f) * 2 ** shift;
    if (!(byte & 0x80)) return [result, p];
    shift += 7;
  }
}

function makeCid(codec: number, block: Uint8Array): Uint8Array {
  const digest = sha256(block);
  return new Uint8Array([
    ...encodeVarint(1), ...encodeVarint(codec),
    ...encodeVarint(HASH_SHA2_256), ...encodeVarint(digest.length), ...digest,
  ]);
}

function parseCid(cid: Uint8Array): number {
  if (!(cid instanceof Uint8Array) || cid.length === 0) throw invalid("CID is not bytes");
  let pos = 0, version: number, codec: number, hashType: number, digestLen: number;
  [version, pos] = decodeVarint(cid, pos);
  if (version !== 1) throw invalid("CID version is not 1");
  [codec, pos] = decodeVarint(cid, pos);
  [hashType, pos] = decodeVarint(cid, pos);
  if (hashType !== HASH_SHA2_256) throw invalid("CID hash is not sha2-256");
  [digestLen, pos] = decodeVarint(cid, pos);
  if (digestLen !== 32 || pos + digestLen !== cid.length) throw invalid("malformed CID digest");
  return codec;
}

const cidKey = (cid: Uint8Array) => [...cid].map((b) => b.toString(16).padStart(2, "0")).join("");

// ── Minimal deterministic DAG-CBOR ─────────────────────────────────

type CborValue = number | string | Uint8Array | CborValue[] | CborLink | Map<string, CborValue>;

class CborLink {
  constructor(readonly cid: Uint8Array) {}
}

function cborHead(major: number, value: number): number[] {
  if (value < 24) return [(major << 5) | value];
  if (value < 0x100) return [(major << 5) | 24, value];
  if (value < 0x10000) return [(major << 5) | 25, value >> 8, value & 0xff];
  if (value < 0x1_0000_0000)
    return [(major << 5) | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
  throw invalid("CBOR value too large for this codec");
}

function cborEncode(value: CborValue): Uint8Array {
  if (value instanceof CborLink) {
    const raw = new Uint8Array(value.cid.length + 1);
    raw.set(value.cid, 1);
    return cborEncodeBytesWithTag(raw);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw invalid("CBOR int out of range");
    if (value >= 0) return new Uint8Array(cborHead(0, value));
    // Negative ints beyond -2^32 are not emitted by this codec's callers.
    const enc = -1 - value;
    if (enc < 24) return new Uint8Array([(1 << 5) | enc]);
    if (enc < 0x100) return new Uint8Array([(1 << 5) | 24, enc]);
    if (enc < 0x10000) return new Uint8Array([(1 << 5) | 25, enc >> 8, enc & 0xff]);
    return new Uint8Array([(1 << 5) | 26, (enc >>> 24) & 0xff, (enc >>> 16) & 0xff, (enc >>> 8) & 0xff, enc & 0xff]);
  }
  if (value instanceof Uint8Array) {
    const out = new Uint8Array(cborHead(2, value.length).length + value.length);
    out.set(cborHead(2, value.length));
    out.set(value, cborHead(2, value.length).length);
    return out;
  }
  if (Array.isArray(value)) {
    const parts = [new Uint8Array(cborHead(4, value.length)), ...value.map(cborEncode)];
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  throw invalid("unsupported CBOR value");
}

function cborEncodeBytesWithTag(raw: Uint8Array): Uint8Array {
  const tag = new Uint8Array([0xd8, 0x2a]);
  const body = cborEncode(raw);
  const out = new Uint8Array(tag.length + body.length);
  out.set(tag); out.set(body, tag.length);
  return out;
}

function readHead(data: Uint8Array, pos: number): [number, number, number] {
  if (pos >= data.length) throw invalid("truncated CBOR");
  const first = data[pos++];
  const major = first >> 5, info = first & 0x1f;
  if (info < 24) return [major, info, pos];
  const widths: Record<number, number> = { 24: 1, 25: 2, 26: 4, 27: 8 };
  const width = widths[info];
  if (!width) throw invalid("non-canonical or indefinite CBOR length");
  if (pos + width > data.length) throw invalid("truncated CBOR");
  let value = 0;
  for (let i = 0; i < width; i++) value = value * 256 + data[pos++];
  const minimum: Record<number, number> = { 24: 24, 25: 0x100, 26: 0x10000, 27: 0x1_0000_0000 };
  if (value < minimum[info]) throw invalid("non-shortest-form CBOR integer");
  return [major, value, pos];
}

function decodeAt(data: Uint8Array, pos: number, depth: number): [CborValue, number] {
  if (depth > 64) throw invalid("CBOR nesting too deep");
  const [major, value, p0] = readHead(data, pos);
  let p = p0;
  if (major === 0) return [value, p];
  if (major === 1) return [-1 - value, p];
  if (major === 2) {
    if (p + value > data.length) throw invalid("truncated CBOR byte string");
    return [data.slice(p, p + value), p + value];
  }
  if (major === 3) {
    if (p + value > data.length) throw invalid("truncated CBOR text string");
    return [new TextDecoder().decode(data.slice(p, p + value)), p + value];
  }
  if (major === 4) {
    const items: CborValue[] = [];
    for (let i = 0; i < value; i++) {
      const [item, np] = decodeAt(data, p, depth + 1);
      items.push(item); p = np;
    }
    return [items, p];
  }
  if (major === 5) {
    const map = new Map<string, CborValue>();
    for (let i = 0; i < value; i++) {
      const [k, np] = decodeAt(data, p, depth + 1);
      if (typeof k !== "string") throw invalid("CBOR map key is not text");
      const [v, np2] = decodeAt(data, np, depth + 1);
      map.set(k, v); p = np2;
    }
    return [map, p];
  }
  if (major === 6) {
    if (value !== 42) throw invalid(`unsupported CBOR tag ${value}`);
    const [raw, np] = decodeAt(data, p, depth + 1);
    if (!(raw instanceof Uint8Array) || raw.length < 2 || raw[0] !== 0)
      throw invalid("malformed tag-42 link");
    return [new CborLink(raw.slice(1)), np];
  }
  throw invalid(`unsupported CBOR major type ${major}`);
}

function cborDecode(data: Uint8Array): CborValue {
  if (!(data instanceof Uint8Array)) throw invalid("block is not bytes");
  const [value, pos] = decodeAt(data, 0, 0);
  if (pos !== data.length) throw invalid("trailing bytes after CBOR value");
  return value;
}

// ── Encoder ────────────────────────────────────────────────────────

export function planLeaves(
  totalBytes: number,
  leafSize: number = LEAF_SIZE_BYTES,
): Array<[number, number]> {
  if (!Number.isSafeInteger(totalBytes) || totalBytes <= 0)
    throw new Error("total_bytes must be a positive int");
  if (!Number.isSafeInteger(leafSize) || leafSize <= 0)
    throw new Error("leaf_size must be a positive int");
  const spans: Array<[number, number]> = [];
  let offset = 0;
  while (offset < totalBytes) {
    const length = Math.min(leafSize, totalBytes - offset);
    spans.push([offset, length]);
    offset += length;
  }
  return spans;
}

export function encodeRoot(
  leaves: Array<readonly [number, Uint8Array]>,
): { rootCid: Uint8Array; blocks: Array<{ cid: Uint8Array; block: Uint8Array }> } {
  const entries = leaves.map(([length, cid]) => {
    if (!Number.isSafeInteger(length) || length < 0)
      throw new Error("leaf length must be a non-negative int");
    parseCid(cid);
    return [length, new Uint8Array(cid)] as [number, Uint8Array];
  });
  if (entries.length === 0) throw new Error("at least one leaf is required");
  if (entries.length === 1) return { rootCid: entries[0][1], blocks: [] };

  const blocks: Array<{ cid: Uint8Array; block: Uint8Array }> = [];
  let level = entries;
  while (level.length > 1) {
    const next: Array<[number, Uint8Array]> = [];
    for (let start = 0; start < level.length; start += FANOUT) {
      const chunk = level.slice(start, start + FANOUT);
      const node: CborValue = chunk.map(([length, cid]) => [length, new CborLink(cid)]);
      const block = cborEncode(node);
      const cid = makeCid(CODEC_DAG_CBOR, block);
      blocks.push({ cid, block });
      next.push([chunk.reduce((n, [l]) => n + l, 0), cid]);
    }
    level = next;
  }
  return { rootCid: level[0][1], blocks };
}

// ── Reader ─────────────────────────────────────────────────────────

export type FetchBlock = (cid: Uint8Array) => Uint8Array;

interface Segment {
  length: number | null;
  cid: Uint8Array | null;
  inline: Uint8Array | null;
}

export interface FblReader {
  size(): number;
  readRange(offset: number, length: number): Uint8Array;
}

export function createFblReader(opts: {
  rootCid: Uint8Array;
  fetchBlock: FetchBlock;
}): FblReader {
  parseCid(opts.rootCid);
  if (typeof opts.fetchBlock !== "function") throw new Error("fetchBlock must be callable");
  const root = new Uint8Array(opts.rootCid);
  const nodeCache = new Map<string, Uint8Array>();
  let segments: Segment[] | null = null;

  function fetch(cid: Uint8Array, node: boolean): Uint8Array {
    const key = node ? cidKey(cid) : null;
    if (key && nodeCache.has(key)) return nodeCache.get(key)!;
    let data: Uint8Array;
    try {
      data = opts.fetchBlock(cid);
    } catch (e) {
      if (e instanceof FblError) throw e;
      throw invalid(`fetchBlock failed for CID: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!(data instanceof Uint8Array)) throw invalid("fetchBlock returned non-bytes");
    if (key) nodeCache.set(key, data);
    return data;
  }

  function flattenCid(cid: Uint8Array, depth: number, declared: number | null): Segment[] {
    if (depth > MAX_DEPTH) throw new FblError("depth-exceeded", `tree deeper than MAX_DEPTH=${MAX_DEPTH}`);
    const codec = parseCid(cid);
    if (codec === CODEC_RAW) return [{ length: declared, cid, inline: null }];
    if (codec !== CODEC_DAG_CBOR) throw invalid(`unsupported CID codec 0x${codec.toString(16)}`);
    return flattenValue(cborDecode(fetch(cid, true)), depth, declared);
  }

  function flattenValue(value: CborValue, depth: number, declared: number | null): Segment[] {
    if (depth > MAX_DEPTH) throw new FblError("depth-exceeded", `tree deeper than MAX_DEPTH=${MAX_DEPTH}`);
    if (value instanceof Uint8Array) {
      if (declared !== null && value.length !== declared)
        throw mismatch(`inline bytes length ${value.length} != declared ${declared}`);
      return [{ length: value.length, cid: null, inline: value }];
    }
    if (value instanceof CborLink) return flattenCid(value.cid, depth + 1, declared);
    if (Array.isArray(value)) {
      const segs: Segment[] = [];
      for (const el of value) segs.push(...flattenNestedByte(el, depth));
      if (declared !== null) {
        if (segs.some((s) => s.length === null) || segs.reduce((n, s) => n + (s.length ?? 0), 0) !== declared)
          throw mismatch(`node length sum != declared ${declared}`);
      }
      return segs;
    }
    throw invalid("invalid FBL node value");
  }

  function flattenNestedByte(el: CborValue, depth: number): Segment[] {
    if (el instanceof Uint8Array) return [{ length: el.length, cid: null, inline: el }];
    if (Array.isArray(el)) {
      if (el.length !== 2) throw invalid("NestedFBL entry must be [length, part]");
      const [length, part] = el;
      if (typeof length !== "number" || !Number.isSafeInteger(length))
        throw invalid("NestedFBL length is not an int");
      if (length < 0) throw mismatch(`negative declared length ${length}`);
      return flattenValue(part, depth + 1, length);
    }
    throw invalid("NestedByte must be bytes or [length, part]");
  }

  function loadSegments(): Segment[] {
    if (segments) return segments;
    const segs = flattenCid(root, 0, null);
    if (segs.length > MAX_LEAVES)
      throw new FblError("too-many-leaves", `tree has more than MAX_LEAVES=${MAX_LEAVES} leaves`);
    segments = segs;
    return segs;
  }

  function fetchLeaf(seg: Segment): Uint8Array {
    const data = fetch(seg.cid!, false);
    if (seg.length !== null && data.length !== seg.length)
      throw mismatch(`leaf length ${data.length} != declared ${seg.length}`);
    return data;
  }

  function size(): number {
    let total = 0;
    for (const seg of loadSegments()) {
      if (seg.length === null) seg.length = fetchLeaf(seg).length;
      total += seg.length;
    }
    return total;
  }

  function readRange(offset: number, length: number): Uint8Array {
    if (!Number.isSafeInteger(offset) || offset < 0) throw invalid("offset must be a non-negative int");
    if (!Number.isSafeInteger(length) || length < 0) throw invalid("length must be a non-negative int");
    if (length === 0) return new Uint8Array(0);
    const total = size();
    if (offset + length > total) throw invalid(`read [${offset}, ${offset + length}) exceeds size ${total}`);
    const out = new Uint8Array(length);
    let written = 0, pos = 0;
    const end = offset + length;
    for (const seg of loadSegments()) {
      const segLen = seg.length!;
      const segEnd = pos + segLen;
      if (segEnd <= offset) { pos = segEnd; continue; }
      if (pos >= end) break;
      const lo = Math.max(offset - pos, 0), hi = Math.min(end - pos, segLen);
      const bytes = seg.inline !== null ? seg.inline : fetchLeaf(seg);
      out.set(bytes.subarray(lo, hi), written);
      written += hi - lo;
      pos = segEnd;
    }
    if (written !== length) throw mismatch(`short read: wanted ${length}, got ${written}`);
    return out;
  }

  return { size, readRange };
}

// ── Manifest CAR (consumer discovery; mirrors haven-cli `fbl.py`) ──
// The manifest piece holds a CARv1 whose root is the FBL root CID. One
// extra block, `{haven_fbl_piece_index: [pieceCid, ...]}`, maps the
// tree's leaves (in order) to the pieces that store them, so a reader
// that can locate the manifest piece needs no extra Arkiv/on-chain
// field. Lengths stay hints (FBL spec: length is not secure).

export const INDEX_MARKER = "haven_fbl_piece_index";

const B32 = "abcdefghijklmnopqrstuvwxyz234567";

/** CIDv1 bytes → base32 (`b…`) string. */
export function cidBytesToStr(cid: Uint8Array): string {
  let bits = 0, acc = 0, out = "b";
  for (const byte of cid) {
    acc = (acc << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(acc >> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

/** Base32 (`b…`) CID string → CIDv1 bytes. Throws on anything else. */
export function cidStrToBytes(text: string): Uint8Array {
  if (!text.startsWith("b")) throw invalid("only base32 (b…) CIDs are supported");
  const out: number[] = [];
  let bits = 0, acc = 0;
  for (const ch of text.slice(1)) {
    const v = B32.indexOf(ch);
    if (v < 0) throw invalid(`bad base32 char ${ch}`);
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { out.push((acc >> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

/** Cheap pre-filter: FBL roots are dag-cbor CIDs. The manifest index is the proof. */
export function isFblRootCandidate(cid: Uint8Array | string): boolean {
  try {
    const raw = typeof cid === "string" ? cidStrToBytes(cid) : cid;
    const [, p] = decodeVarint(raw, 0);
    const [codec] = decodeVarint(raw, p);
    return codec === CODEC_DAG_CBOR;
  } catch { return false; }
}

function cidByteLength(data: Uint8Array, pos: number): number {
  let p = pos;
  [, p] = decodeVarint(data, p); // version
  [, p] = decodeVarint(data, p); // codec
  [, p] = decodeVarint(data, p); // hash code
  const [len, after] = decodeVarint(data, p);
  return after - pos + len;
}

/** Parse a manifest CARv1 into `{cidHex: blockBytes}`. Throws on malformed input. */
export function parseManifestCar(data: Uint8Array): Map<string, Uint8Array> {
  if (!data.length) throw invalid("empty manifest CAR");
  const [headerLen, hp] = decodeVarint(data, 0);
  const header = cborDecode(data.slice(hp, hp + headerLen));
  if (!(header instanceof Map) || header.get("version") !== 1) throw invalid("not a CARv1 header");
  let pos = hp + headerLen;
  const blocks = new Map<string, Uint8Array>();
  while (pos < data.length) {
    const [sectionLen, sp] = decodeVarint(data, pos);
    const section = data.slice(sp, sp + sectionLen);
    if (section.length !== sectionLen) throw invalid("truncated CAR section");
    const clen = cidByteLength(section, 0);
    blocks.set(cidKey(section.slice(0, clen)), section.slice(clen));
    pos = sp + sectionLen;
  }
  return blocks;
}

/** Ordered leaf PieceCIDs from the manifest index block, or null. */
export function extractPieceIndex(blocks: Map<string, Uint8Array>): string[] | null {
  for (const block of blocks.values()) {
    let value: CborValue;
    try { value = cborDecode(block); } catch { continue; }
    if (value instanceof Map && value.has(INDEX_MARKER)) {
      const pieces = value.get(INDEX_MARKER);
      if (Array.isArray(pieces) && pieces.length > 0 &&
          pieces.every((p) => typeof p === "string" && p.startsWith("bafkzcib"))) {
        return pieces as string[];
      }
      return null;
    }
  }
  return null;
}

export interface FblLeafPiece { cid: string; piece: string; length: number }

function flattenManifest(cid: Uint8Array, blocks: Map<string, Uint8Array>, depth: number,
                          out: { cid: string; length: number | null }[]): void {
  if (depth > MAX_DEPTH) throw invalid("FBL tree deeper than MAX_DEPTH");
  const codec = parseCid(cid);
  if (codec === CODEC_RAW) { out.push({ cid: cidBytesToStr(cid), length: null }); return; }
  if (codec !== CODEC_DAG_CBOR) throw invalid(`unsupported CID codec 0x${codec.toString(16)}`);
  const block = blocks.get(cidKey(cid));
  if (!block) throw invalid(`FBL block ${cidBytesToStr(cid)} missing from manifest`);
  const value = cborDecode(block);
  if (!Array.isArray(value)) throw invalid("FBL node is not a NestedByteList");
  for (const el of value) {
    if (!Array.isArray(el) || el.length !== 2) throw invalid("NestedByteList entry must be [length, part]");
    const [length, part] = el as [number, CborValue];
    if (typeof length !== "number" || !Number.isInteger(length) || length < 0)
      throw invalid("NestedByteList length is not a non-negative int");
    const before = out.length;
    if (part instanceof CborLink) flattenManifest(part.cid, blocks, depth + 1, out);
    else if (part instanceof Uint8Array) continue; // inline leaf: no piece
    else throw invalid("unsupported NestedByteList part");
    if (out.length === before + 1 && out[before].length === null) out[before].length = length;
  }
}

/** `[{cid, piece, length}]` from a parsed manifest, or null (legacy/single-piece CAR). */
export function leafPiecesFromManifest(rootCid: Uint8Array | string,
                                       blocks: Map<string, Uint8Array>): FblLeafPiece[] | null {
  const pieces = extractPieceIndex(blocks);
  if (!pieces) return null;
  try {
    const root = typeof rootCid === "string" ? cidStrToBytes(rootCid) : rootCid;
    const leaves: { cid: string; length: number | null }[] = [];
    flattenManifest(root, blocks, 0, leaves);
    const real = leaves.filter((l) => l.cid);
    if (real.length !== pieces.length || real.length > MAX_LEAVES) return null;
    return real.map((leaf, i) => ({ cid: leaf.cid, piece: pieces[i], length: leaf.length ?? 0 }));
  } catch { return null; }
}
