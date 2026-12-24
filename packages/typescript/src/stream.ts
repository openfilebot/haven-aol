/**
 * Seekable, streaming decryption of Haven sealed objects for web clients.
 *
 * This module is a thin adapter over `filecoin-encryption-envelope` (the
 * same library the sealer uses): it owns no CBOR, nonce, AAD, or AES-GCM
 * logic. What it adds is the Haven storage layer the envelope library
 * cannot know about:
 *
 * - `openSealed` turns any `RandomAccessSource` of sealed bytes into a
 *   plaintext random-access object (KEK unwrap via the library's
 *   A256KW unwrapper, ranges via its `decryptRangeWith`).
 * - `httpPieceSource` serves a piece URL byte-range by byte-range.
 * - `singleBlockCarSource` unwraps the single-block CARv1 the storage
 *   layer stores, by offset arithmetic (no copy).
 * - `fblStoredSource` reassembles an FBL (larger-than-one-piece)
 *   release's stored bytes from its manifest + leaf pieces, verifying
 *   every leaf against its CID, using this package's FBL reader.
 *
 * The caller owns key custody and retrieval policy (which URLs, in what
 * order, on which client). This module receives a KEK by value, never
 * stores, logs, or persists it.
 */

import {
  decryptRangeWith,
  parse,
  recipients,
  type ChunkedEnvelopeParams,
  type RandomAccessSource,
} from "filecoin-encryption-envelope";
import {
  cidBytesToStr,
  cidStrToBytes,
  createFblReader,
  leafPiecesFromManifest,
  parseManifestCar,
} from "./fbl.js";

export type { RandomAccessSource } from "filecoin-encryption-envelope";

/** A caller-held epoch/file KEK and its key id, passed by value only. */
export interface KekKey {
  readonly kek: Uint8Array;
  readonly kid?: Uint8Array;
}

/** Progress callback for sequential decryption: (chunkIndex, totalChunks). */
export type DecryptProgress = (chunkIndex: number, totalChunks: number) => void;

/** Plaintext random access over one sealed object. */
export interface SealedObject {
  /** Total plaintext length in bytes. */
  readonly size: number;
  /** The FEE plaintext chunk size this object was sealed with. */
  readonly chunkSize: number;
  /** Authenticated plaintext for `[offset, offset + length)`. */
  readRange(offset: number, length: number, signal?: AbortSignal): Promise<Uint8Array>;
  /** Sequential plaintext chunks (for progressive/MediaSource feeding). */
  chunks(options?: { signal?: AbortSignal; onProgress?: DecryptProgress }): AsyncGenerator<Uint8Array>;
}

/** Cheap prefix check: COSE_Encrypt Tag 96 (`0xd8 0x60`) or Encrypt0 (`0xd0`). */
export function isFeeEnvelope(data: Uint8Array): boolean {
  if (data.length < 2) return false;
  return (data[0] === 0xd8 && data[1] === 0x60) || data[0] === 0xd0;
}

/** Concatenate chunks into one buffer. */
export function concatenateChunks(chunks: readonly Uint8Array[], totalSize?: number): Uint8Array {
  const size = totalSize ?? chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    total += value.length;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** A `RandomAccessSource` over bytes already in memory. */
export function bytesSource(bytes: Uint8Array): RandomAccessSource {
  return {
    size: bytes.length,
    async openRange(offset: number, length: number) {
      return streamOf(bytes.subarray(offset, offset + length));
    },
  };
}

function streamOf(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

/**
 * Open one sealed object: parse its envelope once, recover the CEK from
 * the KEK recipient, and serve authenticated plaintext ranges. Only the
 * ciphertext span a range touches is fetched from `source`.
 */
export async function openSealed(
  source: RandomAccessSource | Uint8Array,
  key: KekKey,
  signal?: AbortSignal,
): Promise<SealedObject> {
  const info = await parse(source, signal ? { signal } : undefined);
  if (info.scheme !== "chunked" || !info.params) {
    throw new Error(`haven-aol/stream: sealed object is scheme "${info.scheme}", not chunked FEE`);
  }
  const params: ChunkedEnvelopeParams = info.params;
  const unwrapper = await recipients.createA256KWUnwrapper([
    key.kid ? { kek: key.kek, kid: key.kid } : { kek: key.kek },
  ]);

  let probedSize: number | undefined = params.plaintextLength;
  async function totalSize(): Promise<number> {
    if (probedSize !== undefined) return probedSize;
    // No declared plaintext length: a 1-byte range reports the total.
    const probe = await decryptRangeWith(source, unwrapper, { offset: 0, length: 1 }, { params });
    probedSize = probe.totalPlaintextLength;
    await probe.stream.cancel().catch(() => {});
    return probedSize;
  }

  async function readRange(offset: number, length: number, rangeSignal?: AbortSignal): Promise<Uint8Array> {
    if (length === 0) return new Uint8Array(0);
    const result = await decryptRangeWith(
      source,
      unwrapper,
      { offset, length },
      rangeSignal ? { params, signal: rangeSignal } : { params },
    );
    return collect(result.stream);
  }

  return {
    get size() {
      return probedSize ?? -1;
    },
    chunkSize: params.chunkSize,
    readRange,
    async *chunks(options?: { signal?: AbortSignal; onProgress?: DecryptProgress }) {
      const total = await totalSize();
      const totalChunks = Math.max(1, Math.ceil(total / params.chunkSize));
      let offset = 0;
      let index = 0;
      while (offset < total) {
        const length = Math.min(params.chunkSize, total - offset);
        yield await readRange(offset, length, options?.signal);
        options?.onProgress?.(index++, totalChunks);
        offset += length;
      }
    },
  };
}

/** The plaintext length; `size` is -1 only until a range read probes it. */
export async function sealedSize(sealed: SealedObject): Promise<number> {
  if (sealed.size < 0) await sealed.readRange(0, 1);
  return sealed.size;
}

// ── Byte sources ────────────────────────────────────────────────────

export interface HttpPieceSourceOptions {
  /** Injectable for tests; defaults to global fetch. */
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

/**
 * A `RandomAccessSource` over one piece URL. Range-capable endpoints
 * (FilBeam, PDP `/public/<piece>`) are fetched range by range; an
 * endpoint that answers 200 instead of 206 is read once, cached, and
 * sliced. Size is discovered with a 1-byte range probe at open time.
 */
export async function httpPieceSource(
  url: string,
  options: HttpPieceSourceOptions = {},
): Promise<RandomAccessSource> {
  const fetchImpl = options.fetchImpl ?? fetch;
  let cachedAll: Uint8Array | undefined;

  async function fetchRange(offset: number, length: number): Promise<Uint8Array> {
    if (cachedAll) return cachedAll.subarray(offset, offset + length);
    const res = await fetchImpl(url, {
      headers: { Range: `bytes=${offset}-${offset + length - 1}` },
      signal: options.signal,
    });
    if (res.status === 200) {
      cachedAll = new Uint8Array(await res.arrayBuffer());
      return cachedAll.subarray(offset, offset + length);
    }
    if (res.status !== 206) throw new Error(`haven-aol/stream: piece fetch HTTP ${res.status} for ${url}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (bytes.length !== length) {
      throw new Error(`haven-aol/stream: short piece range: wanted ${length}, got ${bytes.length}`);
    }
    return bytes;
  }

  // Size probe: `bytes=0-0` yields Content-Range `bytes 0-0/<total>`.
  const probe = await fetchImpl(url, {
    headers: { Range: "bytes=0-0" },
    signal: options.signal,
  });
  let size: number;
  if (probe.status === 206) {
    const contentRange = probe.headers.get("content-range") ?? "";
    const total = Number(/\/(\d+)$/.exec(contentRange)?.[1]);
    if (!Number.isSafeInteger(total) || total <= 0) {
      throw new Error(`haven-aol/stream: cannot learn piece size from Content-Range "${contentRange}"`);
    }
    size = total;
    await probe.arrayBuffer().catch(() => {}); // drain the 1 probe byte
  } else if (probe.status === 200) {
    cachedAll = new Uint8Array(await probe.arrayBuffer());
    size = cachedAll.length;
  } else {
    throw new Error(`haven-aol/stream: piece probe HTTP ${probe.status} for ${url}`);
  }

  return {
    size,
    async openRange(offset: number, length: number) {
      return streamOf(await fetchRange(offset, length));
    },
  };
}

// ── Single-block CAR unwrap (offset arithmetic, no copy) ───────────

function readVarint(bytes: Uint8Array, pos: number): [number, number] {
  let value = 0;
  let shift = 0;
  let p = pos;
  for (;;) {
    if (p >= bytes.length || shift > 63) throw new Error("haven-aol/stream: malformed CAR varint");
    const b = bytes[p++];
    value += (b & 127) * 2 ** shift;
    if (!(b & 128)) return [value, p];
    shift += 7;
  }
}

async function readExact(source: RandomAccessSource, offset: number, length: number): Promise<Uint8Array> {
  return collect(await source.openRange(offset, length));
}

/**
 * View a single-block CARv1 piece source as its payload (the sealed
 * bytes). Bytes already starting with a FEE envelope (tag 96) pass
 * through unchanged. The CAR header is a few dozen bytes; payload
 * ranges map by constant offset.
 */
export async function singleBlockCarSource(piece: RandomAccessSource): Promise<RandomAccessSource> {
  const head = await readExact(piece, 0, Math.min(piece.size, 8192));
  if (head[0] === 0xd8 && head[1] === 0x60) return piece; // already a FEE envelope
  let pos = 0;
  let headerLen: number;
  [headerLen, pos] = readVarint(head, pos);
  pos += headerLen;
  let blockLen: number;
  [blockLen, pos] = readVarint(head, pos);
  const payloadLength = blockLen - 36; // 36-byte CIDv1 (sha2-256)
  const payloadStart = pos + 36;
  if (payloadLength < 0 || payloadStart + payloadLength > piece.size) {
    throw new Error("haven-aol/stream: malformed single-block CAR");
  }
  return {
    size: payloadLength,
    async openRange(offset: number, length: number, signal?: AbortSignal) {
      return piece.openRange(payloadStart + offset, length, signal);
    },
  };
}

/**
 * The URL of another piece at the same endpoint as a registered piece
 * URL: both FilBeam (`https://<address>.<domain>/<pieceCid>`) and PDP
 * (`<serviceURL>/public/<pieceCid>`) URLs carry the piece CID as the
 * final path segment, so a leaf URL is that segment swapped. Throws
 * when the registered URL does not end with the known piece CID.
 */
export function pieceUrlForPiece(baseUrl: string, fromPieceCid: string, toPieceCid: string): string {
  const suffix = `/${fromPieceCid}`;
  if (!baseUrl.endsWith(suffix)) {
    throw new Error("haven-aol/stream: registered URL does not end with the known piece CID, cannot derive another piece URL");
  }
  return baseUrl.slice(0, -suffix.length) + `/${toPieceCid}`;
}

// ── FBL stored-bytes source ─────────────────────────────────────────

/** Fetch one piece's downloaded bytes by PieceCID (client resolves URLs). */
export type FetchPieceBytes = (pieceCid: string) => Promise<Uint8Array>;

export interface FblStoredSourceOptions {
  /** The FBL root CID string (`fcid` on the gated record). */
  rootCid: string;
  /** The manifest piece's downloaded bytes (a manifest CARv1). */
  manifestBytes: Uint8Array;
  /** Leaf piece fetcher, by PieceCID. */
  fetchPiece: FetchPieceBytes;
  onProgress?: (fetchedLeaves: number, totalLeaves: number) => void;
}

const hexKey = (cid: Uint8Array) =>
  Array.from(cid, (b) => b.toString(16).padStart(2, "0")).join("");

function carBlocks(data: Uint8Array): Map<string, Uint8Array> {
  // Generic CARv1 section walk (manifest CARs reuse parseManifestCar;
  // leaf wraps are single-section, so this shares one walker).
  return parseManifestCar(data);
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", copy));
}

/** Leaf bytes from a downloaded piece: raw, or the single-block CAR wrap, hash-verified. */
async function unwrapLeaf(pieceBytes: Uint8Array, leafCid: string, declaredLength: number): Promise<Uint8Array> {
  const cid = cidStrToBytes(leafCid);
  // CIDv1 sha2-256 layout: varints (version, codec, hash, len) then digest.
  let pos = 0;
  for (let i = 0; i < 4; i++) {
    while (cid[pos++] & 128) { /* skip varint */ }
  }
  const wantDigest = cid.subarray(pos);
  const matches = async (bytes: Uint8Array) =>
    (declaredLength === 0 || bytes.length === declaredLength) &&
    (await sha256(bytes)).every((b, i) => b === wantDigest[i]);
  if (await matches(pieceBytes)) return pieceBytes;
  for (const block of carBlocks(pieceBytes).values()) {
    if (await matches(block)) return block;
  }
  throw new Error(`haven-aol/stream: FBL leaf ${leafCid} failed its CID hash check`);
}

/**
 * A `RandomAccessSource` over an FBL release's stored (sealed) bytes,
 * or null when the manifest carries no leaf piece index (then the
 * release is single-piece and the caller uses `singleBlockCarSource`).
 * Leaves download once, in parallel (3 at a time), on first read.
 */
export async function fblStoredSource(
  options: FblStoredSourceOptions,
): Promise<RandomAccessSource | null> {
  const rootCid = cidStrToBytes(options.rootCid);
  const manifestBlocks = parseManifestCar(options.manifestBytes);
  const leafList = leafPiecesFromManifest(rootCid, manifestBlocks);
  if (leafList === null) return null;
  const leaves = leafList;

  let leafBytes: Map<string, Uint8Array> | undefined;
  let loading: Promise<Map<string, Uint8Array>> | undefined;
  function ensureLeaves(): Promise<Map<string, Uint8Array>> {
    if (leafBytes) return Promise.resolve(leafBytes);
    loading ??= (async () => {
      const byCid = new Map<string, Uint8Array>();
      let next = 0;
      let done = 0;
      const worker = async () => {
        while (next < leaves.length) {
          const leaf = leaves[next++];
          const pieceBytes = await options.fetchPiece(leaf.piece);
          byCid.set(leaf.cid, await unwrapLeaf(pieceBytes, leaf.cid, leaf.length));
          options.onProgress?.(++done, leaves.length);
        }
      };
      await Promise.all(Array.from({ length: Math.min(3, leaves.length) }, worker));
      leafBytes = byCid;
      return byCid;
    })();
    return loading;
  }

  const reader = createFblReader({
    rootCid,
    fetchBlock: (cid) => {
      const fromManifest = manifestBlocks.get(hexKey(cid));
      if (fromManifest) return fromManifest;
      const leaf = leafBytes?.get(cidBytesToStr(cid));
      if (leaf) return leaf;
      throw new Error(`haven-aol/stream: FBL block ${cidBytesToStr(cid)} not loaded`);
    },
  });

  return {
    size: reader.size(),
    async openRange(offset: number, length: number) {
      await ensureLeaves();
      return streamOf(reader.readRange(offset, length));
    },
  };
}
