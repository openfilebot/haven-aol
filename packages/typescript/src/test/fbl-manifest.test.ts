/** Manifest-CAR tests, pinned to the fixture haven-cli's Python builder made. */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  cidBytesToStr,
  cidStrToBytes,
  createFblReader,
  extractPieceIndex,
  isFblRootCandidate,
  leafPiecesFromManifest,
  parseManifestCar,
} from "../index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const FIXTURE = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, "tests", "fixtures", "fbl-manifest.json"), "utf-8"),
);
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

describe("FBL manifest CAR", () => {
  for (const name of ["flat", "nested"] as const) {
    it(`resolves ${name} leaves and reads the file back`, () => {
      const v = FIXTURE[name];
      assert.equal(isFblRootCandidate(v.rootCid), true);
      assert.equal(cidBytesToStr(cidStrToBytes(v.rootCid)), v.rootCid);
      const blocks = parseManifestCar(unhex(v.manifestCarHex));
      assert.deepEqual(extractPieceIndex(blocks), v.leaves.map((l: any) => l.piece));
      const leaves = leafPiecesFromManifest(v.rootCid, blocks)!;
      assert.deepEqual(leaves.map((l) => l.cid), v.leaves.map((l: any) => l.cid));
      assert.deepEqual(leaves.map((l) => l.piece), v.leaves.map((l: any) => l.piece));
      const byCid = new Map<string, Uint8Array>(v.leaves.map((l: any) => [l.cid, unhex(l.dataHex)]));
      const reader = createFblReader({
        rootCid: cidStrToBytes(v.rootCid),
        fetchBlock: (cid) => {
          const block = blocks.get(Buffer.from(cid).toString("hex")) ?? byCid.get(cidBytesToStr(cid));
          if (!block) throw new Error("missing block");
          return block;
        },
      });
      assert.deepEqual(reader.readRange(0, reader.size()), unhex(v.fileHex));
    });
  }

  it("returns null for a manifest without an index", () => {
    const blocks = parseManifestCar(unhex(FIXTURE.noIndexManifestCarHex));
    assert.equal(extractPieceIndex(blocks), null);
    assert.equal(leafPiecesFromManifest(FIXTURE.noIndexRootCid, blocks), null);
  });

  it("rejects non-CAR bytes", () => {
    assert.throws(() => parseManifestCar(new Uint8Array([1, 2, 3])));
  });
});
