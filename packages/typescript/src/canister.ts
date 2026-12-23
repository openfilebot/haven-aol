import {
  Actor,
  HttpAgent,
  type ActorMethod,
  type ActorSubclass,
} from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Chain, GateResult, BatchGateResult, type GateRequest } from "./types.js";

/** Candid wire shape returned by `requestDecryptionKey`. */
interface RawGateResultOk {
  encrypted_key: Uint8Array | number[];
  verification_key: Uint8Array | number[];
}

type RawGateResult = { ok: RawGateResultOk } | { err: unknown };

/** Candid wire shape returned by `batchRequestDecryptionKey`. */
interface RawBatchKeyEntry {
  cid: string;
  encrypted_key: Uint8Array | number[];
}

interface RawBatchGateResultOk {
  keys: RawBatchKeyEntry[];
  verification_key: Uint8Array | number[];
}

type RawBatchGateResult = { ok: RawBatchGateResultOk } | { err: unknown };

interface HavenAolCanisterActor {
  requestDecryptionKey: ActorMethod<[GateRequest], RawGateResult>;
  batchRequestDecryptionKey: ActorMethod<[unknown], RawBatchGateResult>;
  getVetKDPublicKey: ActorMethod<[], Uint8Array | number[]>;
  // Protocol v4: market-cap-gated drip verification key (distinct VetKD
  // context "accessol_v4" ⇒ distinct master public key from v1).
  getVetKDPublicKeyV4: ActorMethod<[], Uint8Array | number[]>;
  getAttestationPublicKey: ActorMethod<[], Uint8Array | number[]>;
  getMonthlyActiveUsers: ActorMethod<[], bigint>;
  getMonthlyActiveUsersByEpoch: ActorMethod<[bigint], bigint>;
}

// Candid IDL factory for the Haven-AOL backend canister
const ChainVariant = IDL.Variant({
  EthMainnet: IDL.Null,
  EthSepolia: IDL.Null,
  ArbitrumOne: IDL.Null,
  BaseMainnet: IDL.Null,
  OptimismMainnet: IDL.Null,
});

const GateRequestType = IDL.Record({
  chain: ChainVariant,
  tokenAddress: IDL.Text,
  threshold: IDL.Nat,
  cid: IDL.Text,
  evmAddress: IDL.Text,
  transportPublicKey: IDL.Vec(IDL.Nat8),
  nonce: IDL.Nat,
  signature: IDL.Vec(IDL.Nat8),
  eip712ChainId: IDL.Nat,
  eip712VerifyingContract: IDL.Text,
});

const GateErrorVariant = IDL.Variant({
  InsufficientBalance: IDL.Record({ required: IDL.Nat, actual: IDL.Nat }),
  InvalidAddress: IDL.Text,
  InvalidThreshold: IDL.Null,
  EvmRpcError: IDL.Text,
  VetKDError: IDL.Text,
  InvalidSignature: IDL.Text,
  NonceAlreadyUsed: IDL.Null,
});

const GateResultVariant = IDL.Variant({
  ok: IDL.Record({
    encrypted_key: IDL.Vec(IDL.Nat8),
    verification_key: IDL.Vec(IDL.Nat8),
  }),
  err: GateErrorVariant,
});

const BatchGateRequestType = IDL.Record({
  chain: ChainVariant,
  tokenAddress: IDL.Text,
  threshold: IDL.Nat,
  cids: IDL.Vec(IDL.Text),
  evmAddress: IDL.Text,
  transportPublicKey: IDL.Vec(IDL.Nat8),
  nonce: IDL.Nat,
  signature: IDL.Vec(IDL.Nat8),
  eip712ChainId: IDL.Nat,
  eip712VerifyingContract: IDL.Text,
});

const BatchKeyEntryType = IDL.Record({
  cid: IDL.Text,
  encrypted_key: IDL.Vec(IDL.Nat8),
});

const BatchGateResultVariant = IDL.Variant({
  ok: IDL.Record({
    keys: IDL.Vec(BatchKeyEntryType),
    verification_key: IDL.Vec(IDL.Nat8),
  }),
  err: GateErrorVariant,
});

const idlFactory = () =>
  IDL.Service({
    requestDecryptionKey: IDL.Func([GateRequestType], [GateResultVariant], []),
    batchRequestDecryptionKey: IDL.Func([BatchGateRequestType], [BatchGateResultVariant], []),
    getVetKDPublicKey: IDL.Func([], [IDL.Vec(IDL.Nat8)], ["query"]),
    // Protocol v4 (market-cap-gated drip).
    getVetKDPublicKeyV4: IDL.Func([], [IDL.Vec(IDL.Nat8)], ["query"]),
    getAttestationPublicKey: IDL.Func([], [IDL.Vec(IDL.Nat8)], ["query"]),
    getMonthlyActiveUsers: IDL.Func([], [IDL.Nat], ["query"]),
    getMonthlyActiveUsersByEpoch: IDL.Func([IDL.Nat], [IDL.Nat], ["query"]),
  });

// ============================================================================
// Actor Instance Reuse
// ============================================================================

/**
 * Cache Actor instances per HttpAgent to avoid redundant IDL parsing.
 * Uses WeakMap so actors are GC'd when the agent is GC'd.
 */
const actorCache = new WeakMap<
  HttpAgent,
  Map<string, ActorSubclass<HavenAolCanisterActor>>
>();

function getOrCreateActor(
  agent: HttpAgent,
  canisterId: string,
): ActorSubclass<HavenAolCanisterActor> {
  let agentMap = actorCache.get(agent);
  if (!agentMap) {
    agentMap = new Map();
    actorCache.set(agent, agentMap);
  }
  let actor = agentMap.get(canisterId);
  if (!actor) {
    actor = Actor.createActor<HavenAolCanisterActor>(idlFactory, {
      agent,
      canisterId,
    });
    agentMap.set(canisterId, actor);
  }
  return actor;
}

// ============================================================================
// Public API
// ============================================================================

function buildChainVariant(chain: Chain): Record<string, null> {
  return { [chain]: null };
}

/**
 * Call the canister's requestDecryptionKey endpoint.
 *
 * Returns both the encrypted derived key AND the verification key in one
 * response — eliminates the need for a separate fetchVerificationKey call.
 */
export async function requestDecryptionKey(
  agent: HttpAgent,
  canisterId: string,
  request: {
    chain: Chain;
    tokenAddress: string;
    threshold: bigint;
    cid: string;
    evmAddress: string;
    transportPublicKey: Uint8Array;
    nonce: bigint;
    signature: Uint8Array;
    eip712ChainId: bigint;
    eip712VerifyingContract: string;
  },
): Promise<GateResult> {
  const actor = getOrCreateActor(agent, canisterId);
  const raw = await actor.requestDecryptionKey({
    chain: buildChainVariant(request.chain),
    tokenAddress: request.tokenAddress,
    threshold: request.threshold,
    cid: request.cid,
    evmAddress: request.evmAddress,
    transportPublicKey: request.transportPublicKey,
    nonce: request.nonce,
    signature: request.signature,
    eip712ChainId: request.eip712ChainId,
    eip712VerifyingContract: request.eip712VerifyingContract,
  });

  if ("ok" in raw) {
    return {
      ok: {
        encryptedKey: new Uint8Array(raw.ok.encrypted_key),
        verificationKey: new Uint8Array(raw.ok.verification_key),
      },
    };
  }
  return { err: raw.err } as GateResult;
}

/**
 * Call the canister's batchRequestDecryptionKey endpoint.
 *
 * Returns encrypted derived keys for multiple CIDs in one call,
 * plus the shared verification key.
 */
export async function batchRequestDecryptionKey(
  agent: HttpAgent,
  canisterId: string,
  request: {
    chain: Chain;
    tokenAddress: string;
    threshold: bigint;
    cids: string[];
    evmAddress: string;
    transportPublicKey: Uint8Array;
    nonce: bigint;
    signature: Uint8Array;
    eip712ChainId: bigint;
    eip712VerifyingContract: string;
  },
): Promise<BatchGateResult> {
  const actor = getOrCreateActor(agent, canisterId);
  const raw = await actor.batchRequestDecryptionKey({
    chain: buildChainVariant(request.chain),
    tokenAddress: request.tokenAddress,
    threshold: request.threshold,
    cids: request.cids,
    evmAddress: request.evmAddress,
    transportPublicKey: request.transportPublicKey,
    nonce: request.nonce,
    signature: request.signature,
    eip712ChainId: request.eip712ChainId,
    eip712VerifyingContract: request.eip712VerifyingContract,
  });

  if ("ok" in raw) {
    return {
      ok: {
        keys: raw.ok.keys.map((entry) => ({
          cid: entry.cid,
          encryptedKey: new Uint8Array(entry.encrypted_key),
        })),
        verificationKey: new Uint8Array(raw.ok.verification_key),
      },
    };
  }
  return { err: raw.err } as BatchGateResult;
}

/**
 * Call the canister's getVetKDPublicKey endpoint (verification key).
 * Uses query call (fast path, ~200ms instead of ~5s).
 */
export async function fetchVerificationKey(
  agent: HttpAgent,
  canisterId: string,
): Promise<Uint8Array> {
  const actor = getOrCreateActor(agent, canisterId);
  const result = await actor.getVetKDPublicKey();
  return new Uint8Array(result);
}

/**
 * Call the canister's getVetKDPublicKeyV4 endpoint — the Protocol v4
 * ("accessol_v4" context) verification key.
 *
 * V4 PUBLISHERS MUST USE THIS KEY for IBE encryption: the canister derives
 * drip keys under the v4 context, so wrapping a content key under the v1
 * dpk produces ciphertext no reader can unwrap. Traps server-side until
 * `warmupVetKDPublicKeyV4` has been called once post-deploy.
 */
export async function fetchVerificationKeyV4(
  agent: HttpAgent,
  canisterId: string,
): Promise<Uint8Array> {
  const actor = getOrCreateActor(agent, canisterId);
  const result = await actor.getVetKDPublicKeyV4();
  return new Uint8Array(result);
}

/**
 * Call the canister's getAttestationPublicKey endpoint.
 * Returns the Ed25519 public key used for attestation signatures.
 * Uses query call (fast path, ~200ms).
 */
export async function fetchAttestationPublicKey(
  agent: HttpAgent,
  canisterId: string,
): Promise<Uint8Array> {
  const actor = getOrCreateActor(agent, canisterId);
  const result = await actor.getAttestationPublicKey();
  return new Uint8Array(result);
}

/**
 * Query the canister's HyperLogLog+HIP estimated unique monthly active EVM
 * wallet count (`O(1)` free query; zero wallet addresses stored on-chain).
 *
 * When `epoch` is omitted, calls `getMonthlyActiveUsers()` for the canister's
 * active 30-day `currentEpoch()`. When `epoch` is provided, calls
 * `getMonthlyActiveUsersByEpoch(epoch)` for that specific 30-day epoch
 * (`0n` if no activity was recorded).
 */
export async function fetchMonthlyActiveUsers(
  agent: HttpAgent,
  canisterId: string,
  epoch?: bigint,
): Promise<bigint> {
  if (epoch !== undefined) {
    if (typeof epoch !== "bigint" || epoch < 0n) {
      throw new RangeError(
        `fetchMonthlyActiveUsers: epoch must be a non-negative bigint, got ${String(epoch)}`,
      );
    }
    const actor = getOrCreateActor(agent, canisterId);
    return BigInt(await actor.getMonthlyActiveUsersByEpoch(epoch));
  }
  const actor = getOrCreateActor(agent, canisterId);
  return BigInt(await actor.getMonthlyActiveUsers());
}
