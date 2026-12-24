/**
 * Golden vectors for `haven-aol/stream`: objects sealed with
 * `filecoin-encryption-envelope` (the sealer's exact call shape) must
 * range-decrypt byte-exact through the shared adapters, and a range
 * read must fetch only the ciphertext span it touches.
 */
import assert from "node:assert";
import { createHash, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import * as fee from "filecoin-encryption-envelope";
import {
  httpPieceSource,
  openSealed,
  singleBlockCarSource,
} from "../stream.js";

function streamFromBytes(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(c) {
      if (bytes.length) c.enqueue(bytes);
      c.close();
    },
  });
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let total = 0;
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    total += value.length;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Seal exactly as openfilebot's `encryptFileFee` does. */
async function seal(plaintext: Uint8Array, kek: Uint8Array, kid: Uint8Array): Promise<Uint8Array> {
  const cek = randomBytes(32);
  try {
    return await collect(
      streamFromBytes(plaintext).pipeThrough(
        fee.encrypt({
          cek: new Uint8Array(cek),
          contentLength: plaintext.length,
          recipients: [{ alg: fee.constants.ALG_A256KW, kek, kid }],
        }),
      ),
    );
  } finally {
    cek.fill(0);
  }
}

function varint(n: number): Uint8Array {
  const out: number[] = [];
  let v = n;
  for (;;) {
    const b = v & 127;
    v = Math.floor(v / 128);
    out.push(v ? b | 128 : b);
    if (!v) return new Uint8Array(out);
  }
}

/** The storage layer's single-block CARv1 around a payload. */
function packSingleBlockCar(payload: Uint8Array): Uint8Array {
  const digest = createHash("sha256").update(payload).digest();
  const cid = new Uint8Array([1, 0x55, 0x12, 0x20, ...digest]);
  const header = [
    0xa2, 0x65, ...new TextEncoder().encode("roots"), 0x81, 0xd8, 0x2a,
    0x58, cid.length + 1, 0x00, ...cid, 0x67, ...new TextEncoder().encode("version"), 0x01,
  ];
  const parts = [
    varint(header.length), new Uint8Array(header),
    varint(cid.length + payload.length), cid, payload,
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const kek = new Uint8Array(randomBytes(32));
const kid = new Uint8Array(randomBytes(16));

describe("openSealed over bytes", () => {
  it("range-reads byte-exact slices; chunks() reassembles the whole", async () => {
    const plaintext = new Uint8Array(randomBytes(300_000)); // > 1 chunk
    const sealed = await seal(plaintext, kek, kid);
    const obj = await openSealed(sealed, { kek, kid });
    assert.equal(obj.size, plaintext.length);
    for (const [off, len] of [[0, 100], [100_000, 50_000], [299_999, 1], [131_072, 262_144]] as const) {
      const slice = await obj.readRange(off, len);
      assert.deepEqual(slice, plaintext.subarray(off, off + len), `range ${off}+${len}`);
    }
    const parts: Uint8Array[] = [];
    for await (const chunk of obj.chunks()) parts.push(chunk);
    assert.deepEqual(Buffer.concat(parts), Buffer.from(plaintext));
  });

  it("a wrong kid is refused at open or first read", async () => {
    const sealed = await seal(new TextEncoder().encode("secret"), kek, kid);
    const obj = await openSealed(sealed, { kek, kid: new Uint8Array(randomBytes(16)) }).catch((e) => e as Error);
    if (obj instanceof Error) return;
    await assert.rejects(() => obj.readRange(0, 6));
  });
});

describe("httpPieceSource + singleBlockCarSource", () => {
  it("a mid-file range decrypts fetching far less than the whole piece", async () => {
    const plaintext = new Uint8Array(randomBytes(600_000));
    const sealed = await seal(plaintext, kek, kid);
    const car = packSingleBlockCar(sealed);
    let fetchedBytes = 0;
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      const range = new Headers(init?.headers).get("range") ?? "";
      const m = /^bytes=(\d+)-(\d+)$/.exec(range)!;
      const start = Number(m[1]);
      const end = Math.min(Number(m[2]), car.length - 1);
      const body = car.subarray(start, end + 1);
      fetchedBytes += body.length;
      return new Response(body as BodyInit, {
        status: 206,
        headers: { "content-range": `bytes ${start}-${end}/${car.length}` },
      });
    }) as typeof fetch;

    const piece = await httpPieceSource("https://sp.example/piece", { fetchImpl });
    const sealedSource = await singleBlockCarSource(piece);
    assert.equal(sealedSource.size, sealed.length);
    const obj = await openSealed(sealedSource, { kek, kid });
    const slice = await obj.readRange(400_000, 10_000);
    assert.deepEqual(slice, plaintext.subarray(400_000, 410_000));
    assert.ok(
      fetchedBytes < car.length / 2,
      `range read fetched ${fetchedBytes} of ${car.length} piece bytes — not a range fetch`,
    );
  });
});
