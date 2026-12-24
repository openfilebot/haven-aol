/** Haven-AOL — decrypt-side library for conditional token-gated access on DFINITY ICP. */

// ── v1 (unchanged — see Sprint 0 §"v1 must not change") ──────────────────────

// Types
export type {
  Chain,
  GateMetadata,
  GateRequest,
  GateResult,
  GateError,
  InsufficientBalanceError,
  DecryptOptions,
  GateRequestTypedData,
  BatchGateRequest,
  BatchKeyEntry,
  BatchGateResult,
  BatchGateRequestTypedData,
} from "./types.js";
export { VALID_CHAINS } from "./types.js";

// Functions
export { parseGateMetadata, parseGateMetadataAny } from "./metadata.js";
export { computeDerivationInput } from "./derivation.js";
export { createTransportKeyPair, recoverVetKey, ibeDecryptAesKey, decryptFile } from "./crypto.js";
export {
  requestDecryptionKey,
  batchRequestDecryptionKey,
  fetchVerificationKey,
  fetchVerificationKeyV4,
  fetchAttestationPublicKey,
  fetchMonthlyActiveUsers,
} from "./canister.js";
export { decryptGatedFile, HavenAolError } from "./decrypt.js";
export { buildGateRequestTypedData, buildBatchGateRequestTypedData, parseSignatureHex } from "./eip712.js";

// ── v3 (additive — see tasking/sprint-3-shared-sdks/02-typescript-sdk-v3.md) ─

export type { GateMetadataV3Json, GateRequestV3TypedData } from "./v3.js";
export {
  EPOCH_LENGTH_SECONDS,
  GATE_METADATA_VERSION_V3,
  EIP712_GATE_REQUEST_V3_TYPE_STRING,
  EIP712_GATE_REQUEST_V3_TYPEHASH,
  currentEpoch,
  computeDerivationInputV3,
  buildGateMetadataV3,
  gateMetadataV3ToJson,
  isGateMetadataV3,
  parseGateMetadataV3,
  buildGateRequestV3TypedData,
} from "./v3.js";

// ── v4 (additive — market-cap-gated drip, haven-v4-marketcap-drip.md) ────────

export type { GateMetadataV4Json, GateRequestV4TypedData } from "./v4.js";
export {
  GATE_METADATA_VERSION_V4,
  EIP712_GATE_REQUEST_V4_TYPE_STRING,
  EIP712_GATE_REQUEST_V4_TYPEHASH,
  MARKET_CAP_CACHE_TTL_SECONDS,
  BOND_ADDRESSES,
  isBondAddress,
  computeDerivationInputV4,
  buildGateMetadataV4,
  gateMetadataV4ToJson,
  isGateMetadataV4,
  parseGateMetadataV4,
  buildGateRequestV4TypedData,
} from "./v4.js";

// ── FBL (additive — Flexible Byte Layout for files over one piece) ────────────

export type { FetchBlock, FblReader, FblErrorCode } from "./fbl.js";
export {
  LEAF_SIZE_BYTES,
  FANOUT,
  MAX_DEPTH,
  MAX_LEAVES,
  FBL_LAYOUT_ID,
  FblError,
  planLeaves,
  encodeRoot,
  createFblReader,
  INDEX_MARKER,
  cidBytesToStr,
  cidStrToBytes,
  isFblRootCandidate,
  parseManifestCar,
  extractPieceIndex,
  leafPiecesFromManifest,
} from "./fbl.js";
export type { FblLeafPiece } from "./fbl.js";

// ── Seekable sealed-object streaming (thin over filecoin-encryption-envelope) ──

export type {
  FetchPieceBytes,
  FblStoredSourceOptions,
  HttpPieceSourceOptions,
  DecryptProgress,
  KekKey,
  RandomAccessSource,
  SealedObject,
} from "./stream.js";
export {
  bytesSource,
  concatenateChunks,
  fblStoredSource,
  httpPieceSource,
  isFeeEnvelope,
  openSealed,
  pieceUrlForPiece,
  sealedSize,
  singleBlockCarSource,
} from "./stream.js";

// ── Haven OS cross-site bridge (haven-os:v1) ──────────────────────────────────

export type {
  HavenOsBridgeConfig,
  HavenOsBridgeWalletInfo,
  HavenOsWelcomePayload,
  HavenOsGateKeyResult,
  HavenOsGateKeyQuery,
  HavenOsUnlockGateParams,
  HavenOsBridgeRequest,
  HavenOsBridgeResponse,
  HavenOsBridgeHello,
  HavenOsBridgeWelcome,
  HavenOsBridgeEvent,
  HavenOsBridgeMessage,
  BridgeEip1193Provider,
  HavenOsBridgeClient,
} from "./os-bridge.js";
export {
  HAVEN_OS_BRIDGE_CHANNEL,
  isTrustedHavenOsOrigin,
  getHavenOsBridge,
  registerHavenOsBridge,
} from "./os-bridge.js";
