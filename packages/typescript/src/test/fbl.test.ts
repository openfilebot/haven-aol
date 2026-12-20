/** FBL tests — twin of packages/python/tests/test_haven_aol_fbl.py. */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  FANOUT,
  FBL_LAYOUT_ID,
  LEAF_SIZE_BYTES,
  MAX_DEPTH,
  MAX_LEAVES,
  FblError,
  createFblReader,
  encodeRoot,
  planLeaves,
} from "../index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const FIXTURE = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, "tests", "fixtures", "fbl-vectors.json"), "utf-8"),
);

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest();

function syntheticLeafCid(i: number): Uint8Array {
  return new Uint8Array([1, 0x55, 0x12, 32, ...sha256(`fbl-leaf-${i}`)]);
}
function rawCid(data: Uint8Array): Uint8Array {
  return new Uint8Array([1, 0x55, 0x12, 32, ...sha256(data)]);
}
function syntheticLeafBytes(i: number, length: number): Uint8Array {
  const shift = (i * 31) % 256;
  const pattern = new Uint8Array(256);
  for (let j = 0; j < 256; j++) pattern[j] = (shift + j) % 256;
  const out = new Uint8Array(length);
  for (let j = 0; j < length; j += 256) out.set(pattern.subarray(0, Math.min(256, length - j)), j);
  return out;
}
function expandLengths(spec: any): number[] {
  if (spec.leafLengths) return [...spec.leafLengths];
  const lengths = new Array(spec.leafCount).fill(spec.leafLength);
  if (spec.lastLeafLength !== undefined) lengths[lengths.length - 1] = spec.lastLeafLength;
  return lengths;
}
const key = (cid: Uint8Array) => hex(cid);

function readerFor(vector: any) {
  const store = new Map<string, Uint8Array>();
  let root: Uint8Array;
  let expected: Uint8Array | null = null;
  if (vector.kind === "encode") {
    const lengths = expandLengths(vector.input);
    const leaves = lengths.map((n: number, i: number) => [n, syntheticLeafCid(i)] as const);
    const encoded = encodeRoot(leaves);
    root = encoded.rootCid;
    for (const b of encoded.blocks) store.set(key(b.cid), b.block);
    const parts = lengths.map((n: number, i: number) => syntheticLeafBytes(i, n));
    lengths.forEach((n: number, i: number) => store.set(key(syntheticLeafCid(i)), syntheticLeafBytes(i, n)));
    expected = new Uint8Array(parts.reduce((s: number, p: Uint8Array) => s + p.length, 0));
    let off = 0;
    for (const p of parts) { expected.set(p, off); off += p.length; }
  } else {
    root = unhex(vector.input.rootCidHex);
    for (const b of vector.input.blocks) store.set(b.cidHex, unhex(b.blockHex));
    for (const f of vector.input.fetch) store.set(f.cidHex, unhex(f.dataHex));
  }
  const fetchBlock = (cid: Uint8Array) => {
    const data = store.get(key(cid));
    if (!data) throw new Error("missing block");
    return data;
  };
  return { reader: createFblReader({ rootCid: root, fetchBlock }), expected };
}

describe("fbl constants", () => {
  it("match fixture", () => {
    assert.equal(LEAF_SIZE_BYTES, FIXTURE.constants.leafSizeBytes);
    assert.equal(FANOUT, FIXTURE.constants.fanout);
    assert.equal(MAX_DEPTH, FIXTURE.constants.maxDepth);
    assert.equal(MAX_LEAVES, FIXTURE.constants.maxLeaves);
    assert.equal(FBL_LAYOUT_ID, FIXTURE.constants.layoutId);
  });
});

describe("fbl fixture encode vectors", () => {
  for (const vector of FIXTURE.vectors.filter((v: any) => v.kind === "encode")) {
    it(vector.name, () => {
      const lengths = expandLengths(vector.input);
      const leaves = lengths.map((n: number, i: number) => [n, syntheticLeafCid(i)] as const);
      const { rootCid, blocks } = encodeRoot(leaves);
      assert.equal(hex(rootCid), vector.expected.rootCidHex);
      assert.deepEqual(
        blocks.map((b) => [hex(b.cid), hex(b.block)]),
        vector.expected.blocks.map((b: any) => [b.cidHex, b.blockHex]),
      );
    });
  }
});

describe("fbl fixture reader vectors", () => {
  for (const vector of FIXTURE.vectors) {
    it(vector.name, () => {
      const { reader, expected } = readerFor(vector);
      if (vector.kind === "negative") {
        assert.throws(
          () => reader.readRange(0, Math.max(1, reader.size())),
          (e: any) => e instanceof FblError && e.code === vector.expected.errorCode,
        );
      } else {
        assert.equal(reader.size(), expected!.length);
        assert.deepEqual(reader.readRange(0, expected!.length), expected);
        if (expected!.length > 3)
          assert.deepEqual(reader.readRange(1, expected!.length - 2), expected!.subarray(1, expected!.length - 1));
      }
    });
  }
});

describe("fbl planLeaves / encodeRoot validation", () => {
  it("plans spans", () => {
    assert.deepEqual(planLeaves(10, 4), [[0, 4], [4, 4], [8, 2]]);
    assert.deepEqual(planLeaves(LEAF_SIZE_BYTES), [[0, LEAF_SIZE_BYTES]]);
    assert.throws(() => planLeaves(0));
    assert.throws(() => planLeaves(10, 0));
  });
  it("rejects bad leaves", () => {
    assert.throws(() => encodeRoot([]));
    assert.throws(() => encodeRoot([[-1, syntheticLeafCid(0)]]));
    assert.throws(() => encodeRoot([[1, new Uint8Array([9])]]));
  });
});

describe("fbl round-trip", () => {
  it("reads random ranges byte-for-byte", () => {
    // Deterministic PRNG (mulberry32) so the twin suites use stable data.
    let seed = 20261220;
    const rand = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    for (const leafCount of [2, 17, 1025]) {
      const leafSize = 64;
      const total = leafCount * leafSize - 13;
      const data = new Uint8Array(randomBytes(total));
      const store = new Map<string, Uint8Array>();
      const leaves: Array<readonly [number, Uint8Array]> = [];
      for (const [offset, length] of planLeaves(total, leafSize)) {
        const chunk = data.subarray(offset, offset + length);
        const cid = rawCid(chunk);
        store.set(key(cid), new Uint8Array(chunk));
        leaves.push([length, cid]);
      }
      const { rootCid, blocks } = encodeRoot(leaves);
      for (const b of blocks) store.set(key(b.cid), b.block);
      const reader = createFblReader({
        rootCid,
        fetchBlock: (cid) => store.get(key(cid))!,
      });
      assert.equal(reader.size(), total);
      for (let k = 0; k < 40; k++) {
        const offset = Math.floor(rand() * total);
        const length = Math.floor(rand() * (total - offset + 1));
        assert.deepEqual(reader.readRange(offset, length), data.subarray(offset, offset + length));
      }
      assert.throws(() => reader.readRange(total - 1, 2), FblError);
      assert.throws(() => reader.readRange(-1, 1), FblError);
    }
  });

  it("single leaf passthrough", () => {
    const data = new TextEncoder().encode("hello fbl");
    const cid = rawCid(data);
    const { rootCid, blocks } = encodeRoot([[data.length, cid]]);
    assert.deepEqual(rootCid, cid);
    assert.equal(blocks.length, 0);
    const reader = createFblReader({ rootCid, fetchBlock: () => data });
    assert.equal(reader.size(), data.length);
    assert.deepEqual(reader.readRange(2, 3), data.subarray(2, 5));
  });

  it("accepts bare bytes, single link, and inline bytes roots", () => {
    const dagCid = (block: Uint8Array) => new Uint8Array([1, 0x71, 0x12, 32, ...sha256(block)]);
    // Bare Bytes root: CBOR byte string "hi".
    const bare = new Uint8Array([0x42, 0x68, 0x69]);
    let reader = createFblReader({ rootCid: dagCid(bare), fetchBlock: () => bare });
    assert.equal(reader.size(), 2);
    assert.deepEqual(reader.readRange(0, 2), new Uint8Array([0x68, 0x69]));

    // Single link root -> raw leaf.
    const data = new TextEncoder().encode("linked!");
    const leaf = rawCid(data);
    const linkBlock = new Uint8Array([0xd8, 0x2a, 0x58, 0x25, 0x00, ...leaf]);
    const store = new Map([[key(dagCid(linkBlock)), linkBlock], [key(leaf), data]]);
    reader = createFblReader({ rootCid: dagCid(linkBlock), fetchBlock: (c) => store.get(key(c))! });
    assert.deepEqual(reader.readRange(0, data.length), data);

    // Inline Bytes entry in a NestedByteList.
    const node = new Uint8Array([0x81, 0x43, 0x61, 0x62, 0x63]);
    reader = createFblReader({ rootCid: dagCid(node), fetchBlock: () => node });
    assert.equal(reader.size(), 3);
    assert.deepEqual(reader.readRange(1, 1), new Uint8Array([0x62]));
  });

  it("leaf boundaries never split a FEE STREAM stride", () => {
    assert.equal(LEAF_SIZE_BYTES, 32 * 260_096);
    for (const [offset] of planLeaves(LEAF_SIZE_BYTES * 3 + 1))
      assert.equal(offset % 260_096, 0);
  });
});

describe("fbl streaming proof (Phase 3 stub)", () => {
  it("range-decrypts a mid-file range fetching only covering leaves", () => {
    const CHUNK = 260_080;
    const keyBytes = new TextEncoder().encode("phase3-stub-key");
    // Chunk-wise keystream with big-endian index, matching Python stub.
    const ksBE = (index: number, n: number) => {
      const out = new Uint8Array(n);
      let off = 0, counter = 0;
      while (off < n) {
        const idx = new Uint8Array(4); new DataView(idx.buffer).setUint32(0, index);
        const ctr = new Uint8Array(4); new DataView(ctr.buffer).setUint32(0, counter);
        const b = sha256(new Uint8Array([...keyBytes, ...idx, ...ctr]));
        out.set(b.subarray(0, Math.min(32, n - off)), off);
        off += 32; counter++;
      }
      return out;
    };
    const xorBE = (chunk: Uint8Array, index: number) => {
      const ks = ksBE(index, chunk.length);
      return chunk.map((b, i) => b ^ ks[i]);
    };
    const plaintext = new Uint8Array(randomBytes(100_000));
    const ciphertext = new Uint8Array(plaintext.length);
    for (let i = 0; i < plaintext.length; i += CHUNK)
      ciphertext.set(xorBE(plaintext.subarray(i, i + CHUNK), i / CHUNK), i);

    const store = new Map<string, Uint8Array>();
    const leaves: Array<readonly [number, Uint8Array]> = [];
    for (const [offset, length] of planLeaves(ciphertext.length, Math.floor(LEAF_SIZE_BYTES / 256))) {
      const chunk = ciphertext.subarray(offset, offset + length);
      const cid = rawCid(chunk);
      store.set(key(cid), new Uint8Array(chunk));
      leaves.push([length, cid]);
    }
    const { rootCid, blocks } = encodeRoot(leaves);
    for (const b of blocks) store.set(key(b.cid), b.block);
    const fetched: string[] = [];
    const reader = createFblReader({
      rootCid,
      fetchBlock: (cid) => { fetched.push(key(cid)); return store.get(key(cid))!; },
    });

    const offset = 40_000, length = 5_000;
    const first = Math.floor(offset / CHUNK), start = first * CHUNK;
    const span = reader.readRange(start, offset + length - start);
    const plain = new Uint8Array(span.length);
    for (let j = 0; j < span.length; j += CHUNK)
      plain.set(xorBE(span.subarray(j, j + CHUNK), first + j / CHUNK), j);
    assert.deepEqual(plain.subarray(offset - start, offset - start + length), plaintext.subarray(offset, offset + length));

    const leafKeys = new Set(leaves.map(([, cid]) => key(cid)));
    const fetchedLeaves = fetched.filter((k) => leafKeys.has(k));
    assert.ok(fetchedLeaves.length > 0 && fetchedLeaves.length < leaves.length);
  });
});
