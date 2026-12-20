# Plan: Flexible Byte Layout (FBL) in haven-aol — files larger than one Filecoin piece

Status: ready for implementation. This document is the complete handoff. The
implementing agent is assumed to have **no prior context**: all background,
verified facts, decisions, and rejected alternatives are in here. Follow the
decisions as written; do not re-open them without new evidence. Where a fact
is marked *(unverified)*, verify it in Phase 0 before building on it.

---

## 1. Background

### 1.1 The problem

`haven-cli` (sibling repo, `openfilebot/haven-cli`) cannot store a file larger
than about 1 GiB. Verified facts from that repo (checked 2026-12-20):

- `js-services/synapse-wrapper.ts:205` —
  `const MAX_UPLOAD_SIZE = 1_065_353_216;` — the Synapse SDK per-piece hard
  limit, in bytes.
- `js-services/synapse-wrapper.ts:206` —
  `const MIN_UPLOAD_SIZE = 127;` — below this a PieceCIDv2 cannot be computed.
- `js-services/synapse-wrapper.ts:233` — rejection reasons include
  `TOO_LARGE` and `ENCRYPTION_WOULD_EXCEED`. Anything whose projected size
  (file size × encryption factor 1.001 × CAR factor 1.01 × safety margin
  1.05, `:749`/`:801`) exceeds the cap is rejected with a "compress or split
  the file" user message. Nothing ever splits it. Usable plaintext cap is
  therefore ≈ 0.95 GiB.
- `haven_cli/pipeline/upload_limits.py` mirrors the same constants by parsing
  the TS file at import time, so the Python ingest gate agrees with the
  wrapper. Any change to the cap behaviour must keep these two in agreement.
- Only two layouts exist: files ≤ 32 MiB
  (`SINGLE_BLOCK_THRESHOLD_BYTES`, `js-services/single-block-car.ts:27`) are
  packed as one raw block in a CAR; everything else goes through a chunked
  UnixFS builder (`createUnixfsCarBuilder`, `synapse-wrapper.ts:945`). Both
  produce **one root CID over exactly one piece**, so neither can cover a
  file larger than the piece limit.
- There is no segmentation or multi-part upload code in haven-cli.

The same gap exists in `openfilebot/openfilebot` *(unverified — from project
discussion, not inspected)*: `dsh-arkiv/src/haven.ts` already defines a `seg`
field with `segment_index` and `haven.video.drip.series` /
`haven.video.drip.part` records (gated parts, each pointing at its own
piece), but the `dsh-storage-synapse` plugin mirrors the single-block/UnixFS
split with no split-and-join path, and `payload.size` is checked only as a
non-negative integer.

### 1.2 The proposed solution: FBL

Flexible Byte Layout (FBL) is an IPLD advanced data layout (ADL) for binary
data of any size. Spec: https://ipld.io/specs/advanced-data-layouts/fbl/spec/
(inspected 2026-12-20; status "Prescriptive - Draft"). Its schema, verbatim:

```ipldsch
type FlexibleByteLayout union {
  | Bytes bytes
  | NestedByteList list
  | &FlexibleByteLayout link
} representation kinded

type NestedByteList [ NestedByte ]

type NestedByte union {
  | Bytes bytes
  | NestedFBL list
} representation kinded

type NestedFBL struct {
  length Int
  part FlexibleByteLayout
} representation tuple
```

Three spec properties drive this design:

1. **Readers implement only a range-read function.** The layout algorithm can
   change later without breaking readers. We therefore ship reader and
   encoder as separate surfaces and freeze the reader first.
2. **The tree nests recursively.** One root CID can cover a file of any size:
   a root `NestedByteList` of `[length, link]` entries, each link pointing at
   another `FlexibleByteLayout` stored in its own piece.
3. **`length` is not secure.** A malicious encoder can set it to anything. It
   must never drive quota, billing, buffer allocation, or piece-size
   accounting. Consumers already derive usage from actual piece sizes
   (`stat` / PieceCID); keep it that way. FBL lengths (and openfilebot's
   `payload.size`) are hints to be verified on read, nothing more.

"Sync a single CID" means a single *identifier*: the consumer stores only the
root CID, resolves the tree recursively at read time, and range-reads across
leaves. It does not mean the file is a single stored object — the traversal
layer is exactly what this plan builds.

### 1.3 Why this lives in haven-aol

This repo (`openfilebot/haven-aol`, Haven-AOL = "Always Online") is the
shared library consumed by both haven-cli (Python upload side, TypeScript in
`js-services`) and the player/dapp side. It already holds the cross-stack
pattern this work must follow: one shared JSON fixture under
`tests/fixtures/` pinning byte-exact behaviour across the Python SDK
(`packages/python/src/haven_aol/`), the TypeScript SDK
(`packages/typescript/src/`), and the Motoko canister (`src/backend/`).

The piece that has not been built yet — the FBL codec and range reader — is a
pure layout concern with no storage, gating, or transport policy in it, so it
belongs here, once, with shared test vectors. Per-repo concerns stay in the
consumers (§7): PieceCID mapping, upload orchestration, quota, Arkiv records,
and encryption policy.

### 1.4 FEE encryption: the facts that make streaming work

Haven's ciphertext format is FEE (FRC-0120), implemented in haven-cli at
`haven_cli/crypto/fee.py`. Verified properties the design relies on:

- Scheme 2 chunked AES-256-GCM with the STREAM construction (COSE alg
  `-65793`). Default chunk size 260,080 bytes plaintext; stored stride
  260,096 bytes (chunk + 16-byte tag).
- Chunk nonce = 7-byte base nonce ‖ `uint32be(chunk_index)` ‖ last-chunk flag
  (`_chunk_nonce`, `fee.py:837`). **Each chunk therefore decrypts
  independently, out of order, given the envelope and the CEK.** This was the
  open question for seekable streaming; it is settled: yes.
- The decoder already implements O(chunk_size) byte-range decryption
  (`decrypt_range`, `decrypt_range_with_cek`; `fee.py:1479`+) over a
  `RangeSource` protocol — `size()` + `read_at(offset, length)`
  (`fee.py:1327`). An FBL reader only has to *be* a `RangeSource` over
  virtual concatenated leaves for the existing decryptor to seek.
- One fresh per-file CEK, wrapped by the VetKD KEK inside the envelope.
  Gate modes differ only in KEK derivation: v1 per-CID, v3 per-epoch, v4
  per-market-cap-target (drip).
- v1's gate `cid` value is **not** the storage root CID: `encrypt_step.py:717`
  falls back to `sha256:{plaintext_hash}`. Encrypt-then-slice (§3.2) thus
  creates no CID circularity for any gate mode.

### 1.5 Retrieval: single-piece and range fetch are proven, not assumed

Checked 2026-12-20 against two codebases. The reader's `fetchBlock`
primitive (§3.5) is implementable today:

- haven-cli already downloads **one piece by PieceCID**:
  `download()` routes a PieceCID to `_downloadPieceFromFoc`
  (`js-services/synapse-wrapper.ts:1873`, `:1892`), which resolves a
  retrieval URL for that piece and streams it with `downloadStream({
  expectedPieceCid })`. Providers are also probed per piece with
  `Range: bytes=0-0` (`probeRangeCapability`, `:529`; `rangeCapable` =
  HTTP 206 with a well-formed `Content-Range`).
- `openfilebot/foc-local-first-android` (v0.8.0, commit `16b5ecb`) is a
  published Kotlin library built entirely on per-piece retrieval:
  `PieceRef` is just a PieceCID + size + provider URLs; `RemoteStore`
  races every provider copy of `/piece/{pieceCid}`; and `SeekablePiece`
  exposes `readAt(offset, length)` over an in-flight piece so media
  extractors can seek before the download finishes. Its
  `ExtentCoordinator` (1,319 lines) stripes HTTP `Range` requests across
  providers at logical-block granularity (`LogicalBlockMap`).
- Range support is **per-endpoint, not guaranteed**: the Android library
  learns it (`EndpointStats`, `RangeCapability.VERIFIED_206` vs
  `UNSUPPORTED_200`); an origin that answers a ranged request with 200 OK
  is recorded as range-unsupported and sub-range reads there fail closed
  or fall back. haven-cli's probe shows the same expectation.
- `SeekablePiece`'s own contract names this plan's encryption alignment:
  bytes read before whole-piece PieceCIDv2 verification completes should
  be authenticated per chunk, "e.g. FRC-0120 FEE AES-256-GCM per-chunk
  tags" — exactly the FEE STREAM property in §1.4.

Consequence: Phase 0 no longer gates on whether single-piece fetch exists.
It does. What remains consumer work is an adapter: haven-cli's download
API streams a whole piece to a file path, while the FBL reader wants
bytes back from `fetchBlock` (the Android `SeekablePiece.readAt` shape).

---

## 2. Goal and success criteria

**Goal:** haven-aol gains an FBL encoder and range reader (Python + TypeScript,
byte-identical, fixture-pinned) that let consumers store one file as many
pieces under one root CID and read any byte range back — including
range-decrypting FEE ciphertext for Netflix-style seekable playback.

Done means:

1. A file whose projected size exceeds `MAX_UPLOAD_SIZE` can be laid out as
   an FBL tree whose root CID a reader resolves with no consumer-specific
   code beyond a `fetchBlock(cid) -> bytes` callback.
2. `read_at(offset, length)` returns exactly the bytes a whole-file read
   would, for every offset/length, verified against shared fixtures in both
   languages.
3. Every fetched leaf's actual length is checked against its declared
   `length`; any mismatch, depth overflow, or truncated fetch raises a typed
   error — never a silent short read.
4. Existing small-file behaviour is bit-for-bit unchanged: nothing in this
   plan alters the ≤ 32 MiB single-block path, the UnixFS path for files
   under the cap, or any existing CID.
5. No Motoko canister change. No new gate mode. No change to FEE wire format.

## 3. Key decisions (recommended implementation)

### 3.1 Layering: FBL below storage, above nothing

```text
consumer (haven-cli / openfilebot)
  upload:  file -> [FEE encrypt] -> slice -> per-leaf CAR/piece -> manifest piece
  index:   root CID -> [manifest PieceCID, leaf PieceCIDs in order]   (§7)
haven-aol (this repo)
  fbl.encode: (leaf lengths + leaf CIDs) -> FBL blocks + root CID
  fbl.read:   root CID + fetchBlock -> read_at(offset, length)
```

haven-aol never sees a filesystem, a PieceCID, a Synapse client, or a key.
CIDs are opaque bytes at this layer.

### 3.2 Encryption order: encrypt-then-slice (decided)

Encrypt the whole file as **one** FEE blob (one envelope, one CEK, one gate
record), then slice the *ciphertext* into leaves. FBL `length` values are
therefore stored-byte (ciphertext) lengths; plaintext length comes from the
FEE envelope's plaintext-length label and is verified by the existing FEE
decoder. Rejected alternative — one FEE blob per leaf: it multiplies
envelopes and gate derivations, breaks the one-key-per-file v3 epoch model,
and buys nothing, because STREAM chunks already decrypt independently
(§1.4). The FEE envelope sits at byte 0 of leaf 0; a decrypting reader
fetches leaf 0's prefix first (mirror the prefix-growth loop in
`fee.py:_read_envelope`).

### 3.3 Constants (use exactly these; export from both modules)

| Constant | Value | Why |
|---|---|---|
| `LEAF_SIZE_BYTES` | `8_323_072` | 32 FEE STREAM strides (260,096 × 32). Encrypted leaves align to whole chunks, so a leaf fetch never splits a chunk. ≈ seconds of video, not minutes. |
| `FANOUT` | `1024` | Max entries per `NestedByteList` node. At ~40 B/entry (int + CID) a node block stays ≈ 40 KiB. |
| `MAX_DEPTH` | `10` | Reader hard limit. 1024^10 leaves is beyond any real file; deeper means malicious or corrupt. |
| `MAX_LEAVES` | `1_000_000` | Reader hard limit against tree bombs (≈ 8 TB at default leaf size). |

Leaf size is a *streaming* decision, not a storage-maximum decision: a 1 GiB
leaf would defeat seeking even though it fits a piece. `LEAF_SIZE_BYTES` is
a parameter of the encoder (`plan_leaves`), not baked into the reader; the
reader must accept any leaf sizes the tree declares. Unencrypted files use
the same default leaf size for uniformity.

Portability rule: **the reader contract is whole-leaf fetch.** A consumer's
`fetchBlock` must work against any endpoint, including ones that ignore
`Range` and answer 200 (see §1.5). A consumer *may* optimise inside
`fetchBlock` with verified-206 range requests (the Android
`ExtentCoordinator` model), but the reader must never require sub-leaf
range support. Small leaves are what keep the portable baseline cheap.

### 3.4 Encoding: DAG-CBOR, kinded union, no new dependencies

- Blocks are DAG-CBOR. A CID link is CBOR tag 42 wrapping `0x00 ‖ CID bytes`
  (standard DAG-CBOR link encoding). Root and intermediate blocks use codec
  `0x71` (dag-cbor); leaves are raw bytes (codec `0x55`) whose CID the
  consumer already computes for its CAR.
- House style in `haven_aol.v3`/`v4` is stdlib-only Python. CBOR is not in
  the stdlib, so `fbl.py` carries a **minimal deterministic DAG-CBOR
  encoder/decoder** supporting only: unsigned/negative ints, byte strings,
  text-free maps are *not* needed, lists, and tag-42 links. Shortest-form
  integers only; reject non-canonical input on decode (mirror the strictness
  of `fee.py`'s CBOR validation). TypeScript implements the same byte rules
  with no new npm dependency. The shared fixtures (§4.3) are the contract —
  if both sides match the fixtures byte-for-byte, the hand-rolled codecs are
  correct by construction.
- Layout algorithm (encoder, v1 — readers must not depend on it):
  `plan_leaves(total)` splits into `LEAF_SIZE_BYTES` leaves (last leaf
  short). Group leaf entries into `NestedByteList` nodes of ≤ `FANOUT`
  entries, bottom-up, until one root node remains. The root block is the
  top `NestedByteList`; its CID is the file's root CID. Consumers invoke
  FBL only when the projected size exceeds the piece cap (§7), so in
  production the tree always has many leaves; `encode_root` still handles
  a single leaf as a passthrough (root == leaf CID, no blocks) for codec
  completeness and fixture coverage — that is not a production path.
- Signalling: consumers must record `layout: "fbl-v1"` alongside the root CID
  (haven-cli: next to `filecoin_root_cid`; openfilebot: on the part/series
  record). Do not sniff layout from CID codec alone — be explicit.

### 3.5 Reader semantics

- Interface (both languages): construct with `(root_cid_bytes, fetch_block)`
  where `fetch_block(cid_bytes) -> bytes` is supplied by the consumer
  (piece retrieval in haven-cli/openfilebot; in-memory map in tests).
  Expose `size() -> int` (the *declared* total: sum of root-level lengths)
  and `read_at(offset, length) -> bytes`.
- Clamp or reject out-of-range reads exactly as haven-cli's
  `FileRangeSource.read_at` does: a short result is an error, never padding.
- Verification on every fetch: `len(fetched_leaf_bytes) == declared length`
  for the leaf actually read; intermediate node lengths must equal the sum
  of their children **as fetched**. Raise `FblLengthMismatch` /
  `FblDepthExceeded` / `FblTooManyLeaves` / `FblInvalidNode` (Python), or
  `FblError` with the matching `code` from §4.2 (TypeScript).
- The reader must accept every form the schema allows, not only what the
  v1 encoder emits: a root that is bare `Bytes`, a root that is a single
  link, and `NestedByte` entries that are inline `Bytes`. The v1 encoder
  never emits inline bytes; future layout algorithms may, and per the spec
  (§1.2.1) readers must not need to change when they do.
- Never allocate from a declared length before fetching. Never expose the
  declared total as usage/quota data — document this on `size()` in both
  modules, citing the spec's "not secure" paragraph (§1.2, point 3).
- Cache fetched intermediate nodes per reader instance (a range read walks
  O(depth) nodes); do not cache leaf bytes beyond the current read.

### 3.6 Root/manifest storage (consumer-side, specified here so the codec fits)

The FBL blocks (root + intermediates) are small; the consumer packs them into
one CAR whose root is the FBL root CID (a "manifest piece"), exactly as
`single-block-car.ts` already packs a raw root. Minimum sizes work out:
even a just-over-cap file has ~128 leaves, so the manifest is ≈ 5 KiB —
comfortably above the 127-byte PieceCID floor. The consumer's root→pieces
index then records `[manifestPieceCID, ...leafPieceCIDs]`. This plan does
not build that packing; it only requires `encode` to return **all** blocks
as `(cid_bytes, block_bytes)` pairs so the consumer can pack them unchanged.

---

## 4. What goes into haven-aol (deliverables)

Exactly these files. Anything not listed is out of scope (§7).

### 4.1 Python: `packages/python/src/haven_aol/fbl.py`

Upload/encoder side, stdlib only, module docstring in the house style of
`v4.py` (surface list + design notes). Public surface:

- Constants (§3.3): `LEAF_SIZE_BYTES`, `FANOUT`, `MAX_DEPTH`, `MAX_LEAVES`,
  plus `FBL_LAYOUT_ID = "fbl-v1"`.
- `plan_leaves(total_bytes: int, leaf_size: int = LEAF_SIZE_BYTES) ->
  list[tuple[int, int]]` — `(offset, length)` per leaf. Reject negative or
  zero totals; a single-leaf total returns one entry (caller then skips FBL).
- `encode_root(leaves: Sequence[tuple[int, bytes]]) ->
  tuple[bytes, list[tuple[bytes, bytes]]]` — input `(length, leaf_cid_bytes)`
  per leaf in order; output `(root_cid_bytes, blocks)` with every FBL block
  (root + intermediates) as `(cid_bytes, dag_cbor_bytes)`. CIDv1, sha2-256.
- `class FblReader` — `__init__(self, root_cid: bytes, fetch_block:
  Callable[[bytes], bytes])`, `.size() -> int`, `.read_at(offset, length)
  -> bytes`. Implements the same shape as haven-cli's `RangeSource`
  protocol so it can back FEE `decrypt_range`.
- Exceptions: `FblError` base; `FblLengthMismatch`, `FblDepthExceeded`,
  `FblTooManyLeaves`, `FblInvalidNode` subclasses.
- Internal minimal DAG-CBOR codec (not exported): `_cbor_encode`,
  `_cbor_decode` (strict, shortest-form, tag-42 links only).

### 4.2 TypeScript: `packages/typescript/src/fbl.ts`

Decrypt/reader side (player, dapp, haven-cli `js-services` bridge). Mirror
surface, camelCase: `LEAF_SIZE_BYTES`, `FANOUT`, `MAX_DEPTH`, `MAX_LEAVES`,
`FBL_LAYOUT_ID`, `planLeaves`, `encodeRoot` (needed for fixture parity even
though production encoding is Python-first), `createFblReader({ rootCid,
fetchBlock }) -> { size(), readRange(offset, length) }`, and `FblError`
with `code: "length-mismatch" | "depth-exceeded" | "too-many-leaves" |
"invalid-node"`. Export all of it from `packages/typescript/src/index.ts`.
No new dependencies; `Uint8Array` throughout.

### 4.3 Shared fixtures: `tests/fixtures/fbl-vectors.json`

Same shape as `derivation-v4-vectors.json` (`version`, `constants`,
`vectors[]` with `name` / `kind` / `input` / `expected`). Leaf CIDs in
vectors are synthetic: CIDv1(raw, sha2-256 of the UTF-8 string
`"fbl-leaf-{i}"`), so vectors need no real files. Required vectors:

1. `one-leaf` — 1 leaf; expected: no blocks, root == leaf CID (passthrough).
2. `two-leaves` — root is one `NestedByteList` of 2; pin root CID + block hex.
3. `exact-fanout` — 1024 leaves, one node.
4. `fanout-plus-one` — 1025 leaves, two-level tree; pin every block.
5. `depth-three` — synthetic lengths forcing 3 levels (use tiny declared
   leaf lengths; lengths are just ints to the encoder).
6. `uneven-last-leaf` — lengths `[8_323_072, 8_323_072, 17]`.
7. `negative-length-lie` — kind `negative`: a hand-built node declaring a
   leaf length ≠ its fetched bytes; both readers must raise the typed error.
8. `depth-bomb` — kind `negative`: nested links deeper than `MAX_DEPTH`.
9. `length-sum-lie` — kind `negative`: intermediate length ≠ sum of children.

Both test suites iterate **every** vector; adding a vector in one language
only is a review blocker.

### 4.4 Tests

- `packages/python/tests/test_haven_aol_fbl.py` — fixture parity for all
  vectors; round-trip property: random byte strings (seeded) sliced per
  `plan_leaves`, read back at random `(offset, length)` via an in-memory
  `fetch_block`, compared byte-for-byte; FEE-alignment test: leaf boundaries
  at `LEAF_SIZE_BYTES` never split a 260,096-byte STREAM stride.
- `packages/typescript/src/test/fbl.test.ts` — twin of the Python suite
  against the same fixtures (house pattern: v3/v4 suites are twins).
- No canister tests; `src/backend/` is untouched.

### 4.5 Docs

One paragraph in this repo's `README.md` under Packages pointing at
`fbl` / `fbl.ts`, plus the `size()` "length is not secure" warning repeated
there. No separate design doc — this plan is the design doc; delete or
archive it once the code lands and the README paragraph exists.

## 5. Work plan

**Phase 0 — re-confirm two code facts (an hour, not a gate).**
1. Confirm FEE chunk independence from code (already done for this plan,
   §1.4 — re-confirm `_chunk_nonce` has not changed).
2. Single-piece retrieval is already proven (§1.5): haven-cli's
   `_downloadPieceFromFoc` and the Android library's per-`PieceRef`
   retrieval. No verification spike is needed. The only open check is
   mechanical: confirm the consumer `fetchBlock` adapter (§7) can return
   bytes for one leaf PieceCID without a file-path round-trip.
3. Confirm `encode`-only-for-multi-leaf keeps every existing CID stable:
   run haven-cli's existing single-block and synapse-wrapper tests.

**Phase 1 — codec + fixtures.** Implement `_cbor_*` and `encode_root` /
`encodeRoot`, generate `fbl-vectors.json` from the Python implementation,
then make TypeScript match it byte-for-byte. Exit gate: both suites green
on vectors 1–6.

**Phase 2 — reader + verification.** Implement `FblReader` /
`createFblReader` with §3.5 semantics. Exit gate: negative vectors 7–9 fail
loudly in both languages; seeded round-trip passes (≥ 3 leaf counts:
2, 1025, and one multi-MiB in-memory case).

**Phase 3 — streaming proof (in haven-aol tests only).** Compose the reader
with a FEE blob built by haven-cli's published test vectors if available,
else a local STREAM-construction stub: slice one ciphertext into leaves,
serve via in-memory `fetch_block`, range-decrypt a mid-file range, assert
only the covering leaves were fetched (count `fetch_block` calls) and the
plaintext matches. This proves seek-without-full-download at unit level.
Real Synapse streaming is a consumer task (§7), not tested here.

**Phase 4 — publish.** Bump both package versions together, README paragraph,
delete this plan. Consumers pin the new version; no consumer code changes in
this repo's PRs.

## 6. Validation commands

```bash
# Python (from repo root; requires Python ==3.14.* per packages/python/pyproject.toml)
pip install -e "packages/python[dev]"
python -m pytest packages/python/tests/test_haven_aol_fbl.py -v

# TypeScript
cd packages/typescript && npm ci && npm run build && npm test

# Regression: existing cross-stack suites must stay green
python -m pytest packages/python/tests/ -v
```

Highest-risk check: vector 4 (`fanout-plus-one`) byte parity. If Python and
TypeScript disagree anywhere, they will disagree there first — DAG-CBOR int
and link encoding at tree boundaries is the only genuinely new code.

## 7. Out of scope (consumer follow-ons, specified for handoff)

These are **not** haven-aol work. Each consumer implements them against §4's
surface; they are listed so the implementing agent does not build them here.

- **haven-cli upload:** in `synapse-wrapper.ts`, replace the `TOO_LARGE` /
  `ENCRYPTION_WOULD_EXCEED` rejection with: FEE-encrypt (unchanged) →
  `plan_leaves` → per-leaf CAR/piece upload → `encode_root` → manifest piece
  (§3.6) → record root CID + `layout: "fbl-v1"` + ordered PieceCID list.
  Keep `upload_limits.py` and the wrapper in agreement as today; the cap
  becomes per-leaf, not per-file. Files ≤ cap keep today's paths and CIDs.
  Streaming playback additionally needs an adaptive-bitrate ladder and
  player buffering — FBL+FEE enable the range reads; they do not provide
  the ladder. The `haven.video.drip.*` records are the natural home for
  per-rung roots.
- **haven-cli download/player:** implement `fetch_block` over the existing
  per-piece retrieval (`_downloadPieceFromFoc`,
  `synapse-wrapper.ts:1892`), adapting its file-path streaming to return
  bytes; or follow the Android model (`SeekablePiece.readAt`) where a
  seekable handle already exists. Wrap with `FblReader` as a `RangeSource`,
  feed the existing `decrypt_range` (`haven_cli/cli/download.py:632`
  already calls it). Use verified-206 range fetches inside `fetch_block`
  only as an optimisation; whole-leaf fetch is the contract (§3.3).
- **openfilebot:** `dsh-storage-synapse` implements the same split/join;
  `seg` / `drip.part` records map 1:1 to leaves (`segment_index` == leaf
  order). Treat `payload.size` as unverified: compare against summed actual
  leaf bytes on read, never bill on it *(records unverified, §1.1)*.
- **The < 127-byte floor** (`MIN_UPLOAD_SIZE`) is a PieceCIDv2 storage
  constraint. FBL does not fix it and this plan does not try.
- **Quota/billing** everywhere: actual piece sizes only, as today.

## 8. Risks

| Risk | Mitigation in this plan |
|---|---|
| Hand-rolled DAG-CBOR diverges between languages | Fixtures pin every byte; Phase 1 exit gate is parity, not features |
| Endpoint ignores `Range` (200 instead of 206) | Proven real (§1.5); whole-leaf fetch is the contract, ranges only as verified optimisation |
| Malicious tree (lying lengths, depth bombs) | §3.5 typed errors, `MAX_DEPTH`/`MAX_LEAVES`, no allocation from declared lengths |
| Many small pieces slow uploads (128+ pieces per GiB) | Accepted for v1; leaf size is an encoder parameter, revisit with real upload timings |
| Encoder algorithm baked into readers | Spec forbids it (§1.2.1); readers depend only on schema + `read_at` semantics, so a v2 layout stays readable |

## 9. Sources

- FBL spec (inspected this session): https://ipld.io/specs/advanced-data-layouts/fbl/spec/
- haven-cli: `js-services/synapse-wrapper.ts`, `js-services/single-block-car.ts`,
  `haven_cli/pipeline/upload_limits.py`, `haven_cli/crypto/fee.py`,
  `haven_cli/pipeline/steps/encrypt_step.py`, `haven_cli/cli/download.py`
- foc-local-first-android (v0.8.0): `foc-cache/.../SeekablePiece.kt`,
  `ExtentCoordinator.kt`, `LogicalBlockMap.kt`, `RemoteStore.kt`,
  `PieceRef.kt`, `README.md` (§1.5 per-piece retrieval evidence)
- This repo: `packages/python/src/haven_aol/v3.py`, `v4.py` (house style),
  `packages/typescript/src/index.ts`, `tests/fixtures/derivation-v4-vectors.json`
  (fixture shape), `tests/README.md` (test commands)

