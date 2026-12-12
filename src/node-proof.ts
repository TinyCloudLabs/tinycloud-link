// Node proof tokens: domain-separated Ed25519 tokens signed by a node's did:key.
//
// Kinds:
//   tinycloud.link.start-request/v1  carried in the /start link (req=...) to bind an approval link
//                                    to the holder of the node key (lifetime <= 900s, single use).
//   tinycloud.link.nonce-request/v1  sent as Authorization: Bearer ... to POST /api/v1/nonce
//                                    (lifetime <= 60s, single use).

import {
  canonicalize,
  ed25519PublicKeyFromDidKey,
  fromBase64Url,
  toBase64Url,
} from "@tinycloud/share-envelope";

export const NODE_PROOF_AUDIENCE = "did:web:tinycloud.link";
export const NODE_PROOF_DOMAIN = "tinycloud.link/node-proof/v1\n";
export const START_REQUEST_TYPE = "tinycloud.link.start-request/v1";
export const NONCE_REQUEST_TYPE = "tinycloud.link.nonce-request/v1";
export const START_REQUEST_MAX_LIFETIME_SECONDS = 900;
export const NONCE_REQUEST_MAX_LIFETIME_SECONDS = 60;
export const NODE_PROOF_CLOCK_SKEW_SECONDS = 30;

const NODE_DID_RE = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;
const JTI_RE = /^[A-Za-z0-9_-]{16,64}$/;
const SEGMENT_RE = /^[A-Za-z0-9_-]+$/;
const PAYLOAD_KEYS = ["aud", "exp", "iat", "iss", "jti", "typ"] as const;

export interface NodeSigner {
  did: string;
  sign(bytes: Uint8Array): Promise<Uint8Array>;
}

export type Ed25519VerifyFn = (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;

export type NodeProofCheckResult =
  | { ok: true; nodeDid: string; jti: string; iat: number; exp: number }
  | { ok: false; reason: "invalid" }
  | { ok: false; reason: "expired"; nodeDid: string; jti: string; iat: number; exp: number };

function randomJti(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

function signingInput(payloadSegment: string): Uint8Array {
  return new TextEncoder().encode(`${NODE_PROOF_DOMAIN}${payloadSegment}`);
}

export async function createNodeProof(
  node: NodeSigner,
  opts: { type: string; lifetimeSeconds: number; nowMs?: number; jti?: string }
): Promise<string> {
  const nowMs = opts.nowMs ?? Date.now();
  const jti = opts.jti ?? randomJti();
  const iat = Math.floor(nowMs / 1000);
  const payload = {
    aud: NODE_PROOF_AUDIENCE,
    exp: iat + opts.lifetimeSeconds,
    iat,
    iss: node.did,
    jti,
    typ: opts.type,
  };
  const payloadSegment = toBase64Url(new TextEncoder().encode(canonicalize(payload)));
  const signature = await node.sign(signingInput(payloadSegment));
  return `${payloadSegment}.${toBase64Url(signature)}`;
}

export function createStartRequest(
  node: NodeSigner,
  opts: { nowMs?: number; jti?: string; lifetimeSeconds?: number } = {}
): Promise<string> {
  return createNodeProof(node, {
    type: START_REQUEST_TYPE,
    lifetimeSeconds: START_REQUEST_MAX_LIFETIME_SECONDS,
    ...opts,
  });
}

export function createNonceRequest(
  node: NodeSigner,
  opts: { nowMs?: number; jti?: string; lifetimeSeconds?: number } = {}
): Promise<string> {
  return createNodeProof(node, {
    type: NONCE_REQUEST_TYPE,
    lifetimeSeconds: NONCE_REQUEST_MAX_LIFETIME_SECONDS,
    ...opts,
  });
}

export function checkNodeProof(
  token: unknown,
  opts: {
    type: string;
    maxLifetimeSeconds: number;
    verify: Ed25519VerifyFn;
    nowMs?: number;
  }
): NodeProofCheckResult {
  const invalid: NodeProofCheckResult = { ok: false, reason: "invalid" };
  if (typeof token !== "string" || token.length > 1024) return invalid;
  const parts = token.split(".");
  if (parts.length !== 2 || !SEGMENT_RE.test(parts[0]) || !SEGMENT_RE.test(parts[1])) return invalid;

  let payload: Record<string, unknown>;
  let payloadText: string;
  let signature: Uint8Array;
  try {
    payloadText = new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(parts[0]));
    const parsed = JSON.parse(payloadText) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return invalid;
    payload = parsed as Record<string, unknown>;
    signature = fromBase64Url(parts[1]);
  } catch {
    return invalid;
  }

  const keys = Object.keys(payload).sort();
  if (keys.length !== PAYLOAD_KEYS.length || keys.some((k, i) => k !== PAYLOAD_KEYS[i])) return invalid;
  if (canonicalize(payload) !== payloadText) return invalid;

  const { aud, exp, iat, iss, jti, typ } = payload;
  if (typ !== opts.type || aud !== NODE_PROOF_AUDIENCE) return invalid;
  if (typeof iss !== "string" || !NODE_DID_RE.test(iss)) return invalid;
  if (typeof jti !== "string" || !JTI_RE.test(jti)) return invalid;
  if (
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    !Number.isSafeInteger(iat) ||
    !Number.isSafeInteger(exp) ||
    exp <= iat ||
    exp - iat > opts.maxLifetimeSeconds
  ) {
    return invalid;
  }
  if (signature.length !== 64) return invalid;

  let good = false;
  try {
    good = opts.verify(signature, signingInput(parts[0]), ed25519PublicKeyFromDidKey(iss));
  } catch {
    good = false;
  }
  if (!good) return invalid;

  const now = Math.floor((opts.nowMs ?? Date.now()) / 1000);
  if (iat > now + NODE_PROOF_CLOCK_SKEW_SECONDS || exp <= now - NODE_PROOF_CLOCK_SKEW_SECONDS) {
    return { ok: false, reason: "expired", nodeDid: iss, jti, iat, exp };
  }
  return { ok: true, nodeDid: iss, jti, iat, exp };
}
