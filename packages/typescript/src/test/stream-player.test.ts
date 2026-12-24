/**
 * Pure-helper tests for `haven-aol/stream-player`: the byte-offset and
 * buffered-range math that unbuffered seeking depends on. The MSE
 * plumbing itself needs a browser and is covered by client usage.
 */
import assert from "node:assert";
import { describe, it } from "node:test";
import {
  byteOffsetForTime,
  isBufferedAt,
  rangesOf,
  supportsStreamingPlayback,
} from "../stream-player.js";

describe("byteOffsetForTime", () => {
  it("aligns the estimate down to a FEE chunk boundary", () => {
    // Half of a 1_000_000-byte, 100 s file with 262_144-byte chunks.
    assert.equal(byteOffsetForTime(50, 100, 1_000_000, 262_144), 262_144);
    assert.equal(byteOffsetForTime(0, 100, 1_000_000, 262_144), 0);
    assert.equal(byteOffsetForTime(99, 100, 1_000_000, 262_144), 786_432);
  });

  it("returns 0 when duration or size is unknown, so the pump stays sequential", () => {
    assert.equal(byteOffsetForTime(50, Number.NaN, 1_000_000, 262_144), 0);
    assert.equal(byteOffsetForTime(50, Number.POSITIVE_INFINITY, 1_000_000, 262_144), 0);
    assert.equal(byteOffsetForTime(50, 100, -1, 262_144), 0);
    assert.equal(byteOffsetForTime(50, 0, 1_000_000, 262_144), 0);
  });

  it("clamps a seek past the end to the plaintext size", () => {
    assert.equal(byteOffsetForTime(200, 100, 1_000_000, 262_144), 1_000_000);
  });
});

describe("isBufferedAt / rangesOf", () => {
  const ranges = [
    { start: 0, end: 12.5 },
    { start: 40, end: 55 },
  ];

  it("matches inside, outside, and tolerance edges", () => {
    assert.equal(isBufferedAt(ranges, 6), true);
    assert.equal(isBufferedAt(ranges, 20), false);
    assert.equal(isBufferedAt(ranges, 13.5, 1.5), true);
    assert.equal(isBufferedAt(ranges, 38.4, 1.5), false);
    assert.equal(isBufferedAt(ranges, 38.5, 1.5), true);
  });

  it("snapshots a TimeRanges-shaped value", () => {
    const fake = {
      length: 2,
      start: (i: number) => [0, 40][i],
      end: (i: number) => [12.5, 55][i],
    };
    assert.deepEqual(rangesOf(fake), ranges);
  });
});

describe("supportsStreamingPlayback", () => {
  it("is false without a MediaSource factory (e.g. under Node)", () => {
    assert.equal(supportsStreamingPlayback("video/mp4", null), false);
    assert.equal(supportsStreamingPlayback("video/mp4"), false);
  });

  it("defers to the factory's isTypeSupported", () => {
    const factory = {
      create: () => {
        throw new Error("unused");
      },
      isTypeSupported: (t: string) => t.startsWith("video/mp4"),
      createObjectURL: () => "blob:x",
      revokeObjectURL: () => {},
    };
    assert.equal(supportsStreamingPlayback("video/mp4", factory), true);
    assert.equal(supportsStreamingPlayback("video/webm", factory), false);
  });
});
