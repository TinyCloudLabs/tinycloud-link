// Signed invocations and single-use nonce issuance for tinycloud.link.

import { verifyCompactUcanAuthorization } from "@tinycloud/share-envelope";
import { ed25519 } from "@noble/curves/ed25519";
import { normaliseEmail } from "@tinycloud/sdk-core/held-credentials";
import { ApiError, notPermitted, startUrl } from "./api-error.js";
import { NONCE_REQUEST_MAX_LIFETIME_SECONDS, NONCE_REQUEST_TYPE, checkNodeProof } from "./node-proof.js";
import {
  type RootAttenuation,
  attenuationCovers,
  isNodeDid,
  ownerResourcePrefix,
} from "./root-delegation.js";
import { TOS_VERSION } from "./terms.js";

export const INVOCATION_AUDIENCE = "did:web:tinycloud.link";
export const INVOCATION_FACT_TYPE = "tinycloud.link.invocation/v1";
export const INVOCATION_MAX_LIFETIME_SECONDS = 60;
export const INVOCATION_CLOCK_SKEW_SECONDS = 30;
export const NONCE_TTL_SECONDS = 120;
export const MAX_LIVE_NONCES_PER_NODE = 20;
export const MAX_NONCE_REQUESTS_PER_MINUTE = 30;

const FACT_KEYS = ["bodySha256", "method", "path", "type"] as const;

export interface DelegationRow {
  cid: string;
  root_did: string;
  node_did: string;
  cacao: string;
  siwe_message: string;
  signature: string;
  attenuation_json: string;
  tos_version: string;
  issued_at: string;
  expires_at: string;
  revoked_at?: string | null;
}

export interface AccountRow {
  root_did: string;
  email: string;
  tos_version: string;
  status: string;
}

export interface VerifiedInvocation {
  nodeDid: string;
  rootDid: string;
  delegationCid: string;
  delegationExpiresAt: string;
  account: AccountRow | null;
}

function randomNonce(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256HexOf(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function normaliseEmailKey(email: string | null | undefined): string {
  return email ? normaliseEmail(String(email)) || String(email).trim().toLowerCase() : "";
}

export async function isBanned(
  db: D1Database,
  { dids = [], email = null, emails = [] }: { dids?: string[]; email?: string | null; emails?: string[] }
): Promise<boolean> {
  const list = dids.filter(Boolean).slice(0, 2);
  while (list.length < 2) list.push("");
  const mails = [email, ...emails].filter(Boolean).map(normaliseEmailKey).slice(0, 2);
  while (mails.length < 2) mails.push("");
  const row = await db
    .prepare(
      `SELECT (SELECT COUNT(*) FROM banned_dids WHERE did IN (?, ?)) + (SELECT COUNT(*) FROM banned_emails WHERE email IN (?, ?)) AS n`
    )
    .bind(list[0], list[1], mails[0], mails[1])
    .first<{ n: number }>();
  return Number(row?.n || 0) > 0;
}

export async function latestDelegationForNode(
  db: D1Database,
  nodeDid: string,
  nowMs = Date.now()
): Promise<DelegationRow | null> {
  return db
    .prepare(
      `SELECT cid, root_did, node_did, cacao, siwe_message, signature, attenuation_json, tos_version, issued_at, expires_at
         FROM node_delegations
        WHERE node_did = ? AND revoked_at IS NULL AND expires_at > ?
        ORDER BY issued_at DESC, created_at DESC
        LIMIT 1`
    )
    .bind(nodeDid, new Date(nowMs).toISOString())
    .first<DelegationRow>();
}

function delegationRequired(nodeDid: string): ApiError {
  return new ApiError(
    403,
    "delegation_required",
    "This node has no active tinycloud.link delegation. Open the start link to approve it.",
    { startUrl: startUrl(nodeDid) }
  );
}

function invalid(code: string, message: string): ApiError {
  return new ApiError(401, code, message);
}

export async function issueNonce(
  db: D1Database,
  { authorizationHeader, bodyNode }: { authorizationHeader?: string | null; bodyNode?: unknown } = {},
  nowMs = Date.now()
): Promise<{ nonce: string; expiresAt: string; audience: string }> {
  const header = String(authorizationHeader || "");
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!token) {
    throw invalid("nonce_request_required", "Sign the nonce request with the node key (Authorization: Bearer <nonce request>).");
  }
  const checked = checkNodeProof(token, {
    type: NONCE_REQUEST_TYPE,
    maxLifetimeSeconds: NONCE_REQUEST_MAX_LIFETIME_SECONDS,
    verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
    nowMs,
  });
  if (!checked.ok) {
    if (checked.reason === "expired") {
      throw invalid("nonce_request_expired", "The nonce request is expired or not yet valid. Check the clock and sign a fresh one.");
    }
    throw invalid("nonce_request_invalid", "The nonce request signature or format is invalid. Sign a fresh one with the node key.");
  }
  const nodeDid = checked.nodeDid;
  if (bodyNode !== undefined && bodyNode !== null && bodyNode !== nodeDid) {
    throw new ApiError(400, "invalid_node", "The body node does not match the node that signed the nonce request.");
  }

  const nowIso = new Date(nowMs).toISOString();
  const windowStartIso = new Date(nowMs - 60 * 1000).toISOString();
  const keepUntilIso = new Date(
    Math.max((checked.exp + INVOCATION_CLOCK_SKEW_SECONDS) * 1000, nowMs + 60 * 1000)
  ).toISOString();
  const requestId = `${nodeDid}:${checked.jti}`;

  await db.prepare("DELETE FROM nonce_requests WHERE expires_at <= ?").bind(nowIso).run();
  const recorded = await db
    .prepare(
      `INSERT INTO nonce_requests (id, node_did, expires_at, created_at)
       SELECT ?, ?, ?, ?
        WHERE (SELECT COUNT(*) FROM nonce_requests WHERE node_did = ? AND created_at > ?) < ?
       ON CONFLICT(id) DO NOTHING
       RETURNING id`
    )
    .bind(requestId, nodeDid, keepUntilIso, nowIso, nodeDid, windowStartIso, MAX_NONCE_REQUESTS_PER_MINUTE)
    .first<{ id: string }>();

  if (!recorded) {
    const seen = await db.prepare("SELECT 1 AS n FROM nonce_requests WHERE id = ?").bind(requestId).first();
    if (seen) throw invalid("nonce_request_used", "This nonce request was already used. Sign a fresh one for every nonce.");
    throw new ApiError(
      429,
      "rate_limited",
      `At most ${MAX_NONCE_REQUESTS_PER_MINUTE} nonce requests per minute per node. Wait a minute and retry.`
    );
  }

  const delegation = await latestDelegationForNode(db, nodeDid, nowMs);
  if (!delegation) throw delegationRequired(nodeDid);

  const expiresAt = new Date(nowMs + NONCE_TTL_SECONDS * 1000).toISOString();
  const nonce = randomNonce();
  await db.prepare("DELETE FROM api_nonces WHERE expires_at <= ?").bind(nowIso).run();
  const inserted = await db
    .prepare(
      `INSERT INTO api_nonces (nonce, node_did, expires_at, created_at)
       SELECT ?, ?, ?, ?
        WHERE (SELECT COUNT(*) FROM api_nonces WHERE node_did = ? AND expires_at > ?) < ?
       RETURNING nonce`
    )
    .bind(nonce, nodeDid, expiresAt, nowIso, nodeDid, nowIso, MAX_LIVE_NONCES_PER_NODE)
    .first<{ nonce: string }>();

  if (!inserted) {
    throw new ApiError(429, "too_many_nonces", "Too many unused nonces for this node. Use existing nonces or wait two minutes.");
  }
  return { nonce, expiresAt, audience: INVOCATION_AUDIENCE };
}

export async function assertAccountInGoodStanding(
  db: D1Database,
  { rootDid, nodeDid }: { rootDid: string; nodeDid: string }
): Promise<AccountRow> {
  const account = await db
    .prepare("SELECT root_did, email, tos_version, status FROM accounts WHERE root_did = ?")
    .bind(rootDid)
    .first<AccountRow>();
  if (!account) {
    throw new ApiError(
      403,
      "account_required",
      "No tinycloud.link account exists for this key yet. Open the start link to approve your node.",
      { startUrl: startUrl(nodeDid) }
    );
  }
  if (account.status !== "active" || (await isBanned(db, { dids: [rootDid, nodeDid], email: account.email }))) {
    throw notPermitted();
  }
  if (account.tos_version !== TOS_VERSION) {
    throw new ApiError(
      403,
      "tos_update_required",
      "The tinycloud.link Terms of Service changed. Open the start link to accept the updated terms, then retry.",
      { startUrl: startUrl(nodeDid), tosVersion: TOS_VERSION }
    );
  }
  return account;
}

export async function verifyInvocation({
  db,
  authorizationHeader,
  method,
  path,
  bodyBytes,
  resourcePath,
  ability,
  nowMs = Date.now(),
  checkStanding = true,
}: {
  db: D1Database;
  authorizationHeader: string | null | undefined;
  method: string;
  path: string;
  bodyBytes: Uint8Array;
  resourcePath: string;
  ability: string;
  nowMs?: number;
  checkStanding?: boolean;
}): Promise<VerifiedInvocation> {
  const header = String(authorizationHeader || "");
  if (!header.startsWith("Bearer ")) {
    throw invalid("invocation_required", "Sign this request as your node (Authorization: Bearer <compact UCAN>).");
  }

  let verified;
  try {
    verified = verifyCompactUcanAuthorization(header.slice(7).trim());
  } catch {
    throw invalid("invalid_invocation", "The invocation signature or format is invalid. Re-sign it with the node key and a fresh nonce.");
  }

  const payload = verified.payload as Record<string, unknown>;
  if (!payload.att || typeof payload.att !== "object" || Array.isArray(payload.att)) {
    throw new ApiError(
      400,
      "invalid_invocation",
      `att must be an object: {"tinycloud:link:<rootDid>/<resource>": {"<ability>": [{}]}}.`
    );
  }
  const iss = typeof payload.iss === "string" ? payload.iss : "";
  const nodeDid = iss.split("#", 1)[0];
  if (!isNodeDid(nodeDid)) {
    throw invalid("invalid_invocation", "The invocation issuer must be an Ed25519 did:key.");
  }
  if (payload.aud !== INVOCATION_AUDIENCE) {
    throw invalid("wrong_audience", `The invocation audience must be "${INVOCATION_AUDIENCE}".`);
  }

  const nbf = payload.nbf as number;
  const exp = payload.exp as number;
  const nowSec = Math.floor(nowMs / 1000);
  if (exp - nbf > INVOCATION_MAX_LIFETIME_SECONDS) {
    throw invalid("invocation_too_long", "An invocation may live at most 60 seconds (exp - nbf <= 60).");
  }
  if (nowSec < nbf - INVOCATION_CLOCK_SKEW_SECONDS || nowSec >= exp + INVOCATION_CLOCK_SKEW_SECONDS) {
    throw invalid("invocation_expired", "The invocation is expired or not yet valid. Check the clock, get a fresh nonce and sign again.");
  }

  const fct = Array.isArray(payload.fct) ? payload.fct : [];
  const fact = fct.length === 1 ? (fct[0] as Record<string, unknown>) : null;
  const factKeys = fact && typeof fact === "object" && !Array.isArray(fact) ? Object.keys(fact).sort() : [];
  if (
    factKeys.length !== FACT_KEYS.length ||
    factKeys.some((key, i) => key !== FACT_KEYS[i]) ||
    fact?.type !== INVOCATION_FACT_TYPE
  ) {
    throw invalid(
      "invalid_invocation",
      `fct must be [{"type":"${INVOCATION_FACT_TYPE}","method","path","bodySha256"}].`
    );
  }
  if (fact.method !== method || fact.path !== path) {
    throw invalid(
      "invocation_mismatch",
      `This invocation was signed for ${String(fact.method)} ${String(fact.path)}, not ${method} ${path}.`
    );
  }
  const bodySha256 = await sha256HexOf(bodyBytes);
  if (fact.bodySha256 !== bodySha256) {
    throw invalid(
      "body_hash_mismatch",
      "fct.bodySha256 does not match the request body. Hash the exact bytes sent (lowercase hex SHA-256)."
    );
  }

  const prf = Array.isArray(payload.prf) ? payload.prf : [];
  if (prf.length !== 1 || typeof prf[0] !== "string") {
    throw invalid("invalid_proof", "prf must hold exactly one CID: the root delegation from /api/v1/nodes/<node>/delegation.");
  }

  const delegation = await db
    .prepare(
      "SELECT cid, root_did, node_did, attenuation_json, issued_at, expires_at, revoked_at FROM node_delegations WHERE cid = ?"
    )
    .bind(prf[0])
    .first<DelegationRow>();

  if (!delegation || delegation.node_did !== nodeDid) {
    throw new ApiError(
      403,
      "delegation_required",
      "That delegation is not on file for this node. Fetch the current one or request a new start link approval.",
      { startUrl: startUrl(nodeDid) }
    );
  }
  if (delegation.revoked_at) {
    throw new ApiError(
      403,
      "delegation_revoked",
      "The delegation for this node was revoked. Approve the node again via a new start link.",
      { startUrl: startUrl(nodeDid) }
    );
  }
  const issuedMs = Date.parse(delegation.issued_at);
  const expiresMs = Date.parse(delegation.expires_at);
  if (!(nowMs >= issuedMs - INVOCATION_CLOCK_SKEW_SECONDS * 1000) || !(nowMs < expiresMs)) {
    throw new ApiError(
      403,
      "delegation_expired",
      "The delegation for this node has expired. Open a new start link to renew approval.",
      { startUrl: startUrl(nodeDid) }
    );
  }

  let rootAtt: RootAttenuation | null = null;
  try {
    rootAtt = JSON.parse(delegation.attenuation_json) as RootAttenuation;
  } catch {
    rootAtt = null;
  }

  const att = payload.att as Record<string, unknown>;
  const resource = `${ownerResourcePrefix(delegation.root_did)}${resourcePath}`;
  const attKeys = Object.keys(att);
  const abilities = attKeys.length === 1 ? att[attKeys[0]] : null;
  const abilityKeys =
    abilities && typeof abilities === "object" && !Array.isArray(abilities) ? Object.keys(abilities) : [];
  const caveats =
    abilityKeys.length === 1 ? (abilities as Record<string, unknown>)[abilityKeys[0]] : null;
  const caveatsOk =
    Array.isArray(caveats) &&
    caveats.length === 1 &&
    Boolean(caveats[0]) &&
    typeof caveats[0] === "object" &&
    !Array.isArray(caveats[0]) &&
    Object.keys(caveats[0] as Record<string, unknown>).length === 0;

  if (
    attKeys.length !== 1 ||
    abilityKeys.length !== 1 ||
    !caveatsOk ||
    attKeys[0] !== resource ||
    abilityKeys[0] !== ability
  ) {
    throw invalid(
      "wrong_capability",
      `This request needs att = {"${resource}": {"${ability}": [{}]}} and nothing else.`
    );
  }

  if (!attenuationCovers(rootAtt, resource, ability)) {
    throw new ApiError(403, "not_delegated", "The delegation does not cover this resource or ability.");
  }

  const nnc = typeof payload.nnc === "string" ? payload.nnc : "";
  const consumed = await db
    .prepare("DELETE FROM api_nonces WHERE nonce = ? AND node_did = ? AND expires_at > ? RETURNING nonce")
    .bind(nnc, nodeDid, new Date(nowMs).toISOString())
    .first<{ nonce: string }>();
  if (!consumed) {
    throw invalid("nonce_invalid", "The nonce is unknown, used or expired. Get a fresh one from POST /api/v1/nonce for every request.");
  }

  const account = checkStanding
    ? await assertAccountInGoodStanding(db, { rootDid: delegation.root_did, nodeDid })
    : null;

  return {
    nodeDid,
    rootDid: delegation.root_did,
    delegationCid: delegation.cid,
    delegationExpiresAt: delegation.expires_at,
    account,
  };
}
