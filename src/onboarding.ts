// Onboarding: accept Terms of Service, prove email once per account, and sign one
// root delegation from the account (did:pkh:eip155:1) to the node's did:key.

import { normaliseEmail, sdHash, verifyHeldEmailCredential } from "@tinycloud/sdk-core/held-credentials";
import { ed25519 } from "@noble/curves/ed25519";
import { ed25519PublicKeyFromDidKey, fromBase64Url, toBase64Url } from "@tinycloud/share-envelope";
import { ApiError, notPermitted, startUrl } from "./api-error.js";
import {
  PROFILE_ROWS,
  loadIssuerSet,
  randomBase64Url,
  randomHex,
  toHeldIssuerSet,
  verifyOpenCredentialsCredential,
} from "./credentials.js";
import { type DelegationRow, isBanned, latestDelegationForNode } from "./invocation.js";
import { START_REQUEST_MAX_LIFETIME_SECONDS, START_REQUEST_TYPE, checkNodeProof } from "./node-proof.js";
import { emailBindingBytes } from "./onboarding-binding.js";
import {
  type RootAttenuation,
  type RootDelegationPayload,
  cacaoCid,
  canonicalRootDid,
  clampDelegationDays,
  composeRootDelegation,
  encodeCacao,
  isNodeDid,
  verifyRootSignature,
} from "./root-delegation.js";
import { TOS_VERSION, tosHash, tosResourceUri } from "./terms.js";
import type { Env } from "./types.js";

export const ONBOARDING_TTL_SECONDS = 15 * 60;
export const MAX_PENDING_PER_NODE = 5;

const HELD_EMAIL_ISSUERS = [{ issuerDid: "did:web:issuer.credentials.org" }];
const DIRECT_EMAIL_PROFILE = "tinycloud.email-proof/v1";
const HOLDER_DID_RE = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;

interface VerifiedEmailProof {
  email: string;
  credentialId: string;
  sdHash: string;
}

function verifyEmailCredential(env: Env, sdJwt: string, rootDid: string, nowMs: number): VerifiedEmailProof {
  let verified;
  try {
    verified = verifyHeldEmailCredential(sdJwt, {
      now: new Date(nowMs),
      issuerSet: toHeldIssuerSet(loadIssuerSet(env)),
      acceptedIssuers: HELD_EMAIL_ISSUERS,
      didMethods: { issuer: ["web"] },
      owner: rootDid,
    });
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code || "";
    if (code === "nonce-account-mismatch") {
      throw new ApiError(
        403,
        "email_credential_wrong_account",
        "That email proof belongs to a different account. Prove the email again while signed in with this account."
      );
    }
    throw new ApiError(400, "invalid_email_credential", "The email proof could not be verified. Prove the email again.");
  }
  const email = normaliseEmail(String(verified.claims?.email || ""));
  if (!email) {
    throw new ApiError(400, "invalid_email_credential", "The email proof must disclose the email address.");
  }
  return { email, credentialId: verified.credentialId, sdHash: sdHash(sdJwt) };
}

function verifyDirectEmailProof(
  env: Env,
  emailProof: Record<string, unknown>,
  rootDid: string,
  nowMs: number
): VerifiedEmailProof {
  const invalid = () =>
    new ApiError(400, "invalid_email_credential", "The email proof could not be verified. Prove the email again.");
  const envelope = emailProof?.envelope as Record<string, unknown> | undefined;
  const holderDid = envelope?.subjectDid;
  if (
    !envelope ||
    typeof envelope !== "object" ||
    typeof emailProof.signature !== "string" ||
    typeof holderDid !== "string" ||
    !HOLDER_DID_RE.test(holderDid) ||
    (envelope.profile as { id?: string } | undefined)?.id !== DIRECT_EMAIL_PROFILE
  ) {
    throw invalid();
  }
  const row = PROFILE_ROWS[DIRECT_EMAIL_PROFILE];
  const claims = envelope.claims as { email?: string } | undefined;
  const email = normaliseEmail(String(claims?.email || ""));
  if (!email || claims?.email !== email) throw invalid();

  try {
    verifyOpenCredentialsCredential({
      envelope,
      requirement: { claims: { email } },
      projection: {
        profile: { id: row.profile, version: row.profileVersion },
        credentialType: { id: row.vct, version: 1 },
        issuerDid: String(envelope.issuerDid || ""),
        issuerKid: String(envelope.issuerKid || ""),
        descriptorDigest: row.descriptorDigest,
      },
      issuerSet: loadIssuerSet(env),
      expectedHolderDid: holderDid,
      nowMs,
    });
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code;
    if (code === "credential_stale" || code === "credential_expired") {
      throw new ApiError(400, "email_credential_expired", "The email proof is too old. Prove the email again.");
    }
    throw invalid();
  }

  let good = false;
  try {
    const bytes = emailBindingBytes({
      rootDid,
      credentialId: String(envelope.credentialId || ""),
      holderDid,
    });
    good = ed25519.verify(fromBase64Url(emailProof.signature), bytes, ed25519PublicKeyFromDidKey(holderDid), {
      zip215: false,
    });
  } catch {
    good = false;
  }
  if (!good) {
    throw new ApiError(
      403,
      "email_credential_wrong_account",
      "That email proof belongs to a different account. Prove the email again while signed in with this account."
    );
  }
  return {
    email,
    credentialId: String(envelope.credentialId),
    sdHash: sdHash(String(envelope.credential)),
  };
}

function nodeInUse(nodeDid: string): ApiError {
  return new ApiError(
    409,
    "node_in_use",
    "This node key is already approved by another account. Generate a new node key and start link.",
    { nodeDid }
  );
}

async function assertNodeNotHeldByAnotherRoot(
  db: D1Database,
  nodeDid: string,
  rootDid: string,
  nowMs: number
): Promise<void> {
  const other = await db
    .prepare(
      `SELECT 1 AS n FROM node_delegations
        WHERE node_did = ? AND root_did != ? AND revoked_at IS NULL AND expires_at > ?
        LIMIT 1`
    )
    .bind(nodeDid, rootDid, new Date(nowMs).toISOString())
    .first();
  if (other) throw nodeInUse(nodeDid);
}

function startRequestError(status: number, code: string, message: string, nodeDid?: string): ApiError {
  return new ApiError(status, code, message, nodeDid ? { startUrl: startUrl(nodeDid) } : {});
}

export function checkStartRequest(token: unknown, nodeDid: string, nowMs = Date.now()) {
  const checked = checkNodeProof(token, {
    type: START_REQUEST_TYPE,
    maxLifetimeSeconds: START_REQUEST_MAX_LIFETIME_SECONDS,
    verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
    nowMs,
  });
  if ("nodeDid" in checked && checked.nodeDid !== nodeDid) {
    return { ok: false as const, reason: "invalid" as const };
  }
  return checked;
}

function startRequestId(nodeDid: string, jti: string): string {
  return `${nodeDid}:${jti}`;
}

async function acceptStartRequest(
  db: D1Database,
  token: unknown,
  nodeDid: string,
  nowMs: number
): Promise<{ id: string; expiresMs: number }> {
  const checked = checkStartRequest(token, nodeDid, nowMs);
  if (!checked.ok && checked.reason !== "expired") {
    throw startRequestError(
      400,
      "start_request_invalid",
      "This start link was not created by this node. Generate a fresh start link from your node."
    );
  }
  const id = startRequestId(nodeDid, checked.jti);
  const nowIso = new Date(nowMs).toISOString();
  const expiresIso = new Date(checked.exp * 1000).toISOString();
  const graceEndsMs = (checked.exp + ONBOARDING_TTL_SECONDS) * 1000;

  await db
    .prepare("DELETE FROM start_requests WHERE expires_at <= ?")
    .bind(new Date(nowMs - 24 * 60 * 60 * 1000).toISOString())
    .run();

  if (checked.ok) {
    await db
      .prepare(
        "INSERT INTO start_requests (id, node_did, expires_at, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO NOTHING"
      )
      .bind(id, nodeDid, expiresIso, nowIso)
      .run();
  }

  const row = await db
    .prepare("SELECT node_did, used_at FROM start_requests WHERE id = ?")
    .bind(id)
    .first<{ node_did: string; used_at: string | null }>();

  if (!row || (!checked.ok && nowMs >= graceEndsMs)) {
    throw startRequestError(
      410,
      "start_request_expired",
      "This start link has expired. Generate a fresh start link from your node.",
      nodeDid
    );
  }
  if (row.used_at) {
    throw startRequestError(
      410,
      "start_request_used",
      "This start link was already used. Generate a fresh start link from your node.",
      nodeDid
    );
  }

  return {
    id,
    expiresMs: Math.max(checked.exp * 1000, Math.min(graceEndsMs, nowMs + ONBOARDING_TTL_SECONDS * 1000)),
  };
}

export async function prepareOnboarding(
  env: Env,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const rootDid = canonicalRootDid(body?.rootDid);
  if (!rootDid) {
    throw new ApiError(400, "invalid_root", "rootDid must be did:pkh:eip155:1:<address> (sign in with OpenKey first).");
  }
  const nodeDid = String(body?.nodeDid ?? body?.agentDid ?? "");
  if (!isNodeDid(nodeDid)) {
    throw new ApiError(400, "invalid_node", "nodeDid must be the node's Ed25519 did:key from the start link.");
  }
  if (body.tosAccepted !== true || body.tosVersion !== TOS_VERSION) {
    throw new ApiError(
      400,
      "tos_not_accepted",
      `Accept the tinycloud.link Terms of Service (version ${TOS_VERSION}) to continue.`,
      { tosVersion: TOS_VERSION, termsUrl: "https://tinycloud.link/terms" }
    );
  }
  const hash = await tosHash();
  if (body.tosHash !== undefined && body.tosHash !== hash) {
    throw new ApiError(
      409,
      "tos_changed",
      "The terms changed while this page was open. Reload the page and accept them again.",
      { startUrl: startUrl(nodeDid) }
    );
  }
  const days = clampDelegationDays(body.days);
  const start = await acceptStartRequest(db, body.startRequest, nodeDid, nowMs);

  const proof =
    typeof body.sdJwt === "string" && body.sdJwt
      ? verifyEmailCredential(env, body.sdJwt, rootDid, nowMs)
      : body.emailProof && typeof body.emailProof === "object"
        ? verifyDirectEmailProof(env, body.emailProof as Record<string, unknown>, rootDid, nowMs)
        : null;

  await assertNodeNotHeldByAnotherRoot(db, nodeDid, rootDid, nowMs);

  const issuedAtMs = Math.floor(nowMs / 1000) * 1000;
  const expiresAtMs = issuedAtMs + days * 24 * 60 * 60 * 1000;
  const { message, payload, attenuation } = composeRootDelegation({
    rootDid,
    nodeDid,
    nonce: randomHex(16),
    issuedAtMs,
    expiresAtMs,
    tosVersion: TOS_VERSION,
    tosUri: tosResourceUri(hash),
    sdHash: proof?.sdHash,
  });

  const id = randomBase64Url(18);
  const nowIso = new Date(nowMs).toISOString();
  const pendingExpiresAt = new Date(Math.min(nowMs + ONBOARDING_TTL_SECONDS * 1000, start.expiresMs)).toISOString();
  await db.prepare("DELETE FROM onboarding_requests WHERE expires_at <= ?").bind(nowIso).run();

  const inserted = await db
    .prepare(
      `INSERT INTO onboarding_requests (id, root_did, node_did, email, email_credential_id, tos_version, tos_hash, siwe_message, payload_json, expires_at, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        WHERE (SELECT COUNT(*) FROM onboarding_requests WHERE node_did = ? AND expires_at > ?) < ?
       RETURNING id`
    )
    .bind(
      id,
      rootDid,
      nodeDid,
      proof?.email ?? null,
      proof?.credentialId ?? null,
      TOS_VERSION,
      hash,
      message,
      JSON.stringify({ payload, attenuation, startRequestId: start.id }),
      pendingExpiresAt,
      nowIso,
      nodeDid,
      nowIso,
      MAX_PENDING_PER_NODE
    )
    .first<{ id: string }>();

  if (!inserted) {
    throw new ApiError(429, "too_many_pending", "Too many pending approvals for this node. Finish one or wait 15 minutes.");
  }

  return {
    id,
    message,
    rootDid,
    nodeDid,
    email: proof?.email ?? null,
    tosVersion: TOS_VERSION,
    tosHash: hash,
    days,
    delegationExpiresAt: payload.exp,
    expiresAt: pendingExpiresAt,
  };
}

export async function completeOnboarding(
  env: Env,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const id = typeof body?.id === "string" ? body.id : "";
  const signature = typeof body?.signature === "string" ? body.signature : "";
  if (!id || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw new ApiError(400, "invalid_request", "Send { id, signature } with the 65-byte hex signature of the prepared message.");
  }
  const nowIso = new Date(nowMs).toISOString();
  const row = await db
    .prepare(
      `DELETE FROM onboarding_requests WHERE id = ? AND expires_at > ?
       RETURNING id, root_did, node_did, email, email_credential_id, tos_version, tos_hash, siwe_message, payload_json`
    )
    .bind(id, nowIso)
    .first<{
      id: string;
      root_did: string;
      node_did: string;
      email: string | null;
      email_credential_id: string | null;
      tos_version: string;
      tos_hash: string;
      siwe_message: string;
      payload_json: string;
    }>();

  if (!row) {
    throw new ApiError(410, "onboarding_expired", "This approval expired or was already used. Start again from the start link.");
  }
  if (row.tos_version !== TOS_VERSION || row.tos_hash !== (await tosHash())) {
    throw new ApiError(
      409,
      "tos_changed",
      "The terms changed while this page was open. Reload the page and accept them again.",
      { startUrl: startUrl(row.node_did) }
    );
  }
  if (!(await verifyRootSignature({ rootDid: row.root_did, message: row.siwe_message, signatureHex: signature }))) {
    throw new ApiError(401, "invalid_signature", "The signature does not match this account and message. Start again from the start link.");
  }

  const { payload, attenuation, startRequestId: startId } = JSON.parse(row.payload_json) as {
    payload: RootDelegationPayload;
    attenuation: RootAttenuation;
    startRequestId?: string;
  };
  if (typeof startId !== "string" || !startId) {
    throw startRequestError(
      410,
      "start_request_expired",
      "This start link has expired. Generate a fresh start link from your node.",
      row.node_did
    );
  }
  const cacao = encodeCacao(payload, signature);
  const cid = cacaoCid(cacao);

  const account = await db
    .prepare("SELECT email, status FROM accounts WHERE root_did = ?")
    .bind(row.root_did)
    .first<{ email: string; status: string }>();
  if (!account && !row.email) {
    throw new ApiError(409, "email_required", "Prove an email address for this account first.");
  }
  const email = account ? account.email : (row.email as string);
  const emails = [email, row.email].filter((e): e is string => Boolean(e));
  if ((account && account.status !== "active") || (await isBanned(db, { dids: [row.root_did, row.node_did], emails }))) {
    throw notPermitted();
  }

  await assertNodeNotHeldByAnotherRoot(db, row.node_did, row.root_did, nowMs);

  await db.batch([
    db
      .prepare(
        `INSERT INTO node_delegations (cid, root_did, node_did, cacao, siwe_message, signature, attenuation_json, tos_version, issued_at, expires_at, created_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
          WHERE NOT EXISTS (
            SELECT 1 FROM node_delegations
             WHERE node_did = ? AND root_did != ? AND revoked_at IS NULL AND expires_at > ?)
            AND EXISTS (SELECT 1 FROM start_requests WHERE id = ? AND node_did = ? AND used_at IS NULL)
         ON CONFLICT(cid) DO NOTHING`
      )
      .bind(
        cid,
        row.root_did,
        row.node_did,
        toBase64Url(cacao),
        row.siwe_message,
        signature.toLowerCase(),
        JSON.stringify(attenuation),
        row.tos_version,
        new Date(Date.parse(payload.iat)).toISOString(),
        new Date(Date.parse(payload.exp)).toISOString(),
        nowIso,
        row.node_did,
        row.root_did,
        nowIso,
        startId,
        row.node_did
      ),
    db
      .prepare(
        `UPDATE start_requests SET used_at = ?, delegation_cid = ?
          WHERE id = ? AND used_at IS NULL
            AND EXISTS (SELECT 1 FROM node_delegations WHERE cid = ? AND root_did = ?)`
      )
      .bind(nowIso, cid, startId, cid, row.root_did),
    db
      .prepare(
        `INSERT INTO accounts (root_did, email, email_credential_id, tos_version, tos_hash, accepted_at, status, created_at, updated_at)
         SELECT ?, ?, ?, ?, ?, ?, 'active', ?, ?
          WHERE EXISTS (SELECT 1 FROM node_delegations WHERE cid = ? AND root_did = ?)
         ON CONFLICT(root_did) DO UPDATE SET
           tos_version = excluded.tos_version,
           tos_hash = excluded.tos_hash,
           accepted_at = excluded.accepted_at,
           updated_at = excluded.updated_at`
      )
      .bind(row.root_did, email, row.email_credential_id || "", row.tos_version, row.tos_hash, nowIso, nowIso, nowIso, cid, row.root_did),
    db
      .prepare(
        `INSERT INTO tos_acceptances (root_did, tos_version, tos_hash, delegation_cid, accepted_at)
         SELECT ?, ?, ?, ?, ?
          WHERE EXISTS (SELECT 1 FROM node_delegations WHERE cid = ? AND root_did = ?)
         ON CONFLICT(root_did, delegation_cid) DO NOTHING`
      )
      .bind(row.root_did, row.tos_version, row.tos_hash, cid, nowIso, cid, row.root_did),
    db
      .prepare(
        `INSERT INTO account_emails (root_did, email, email_credential_id, created_at)
         SELECT ?, ?, ?, ?
          WHERE ? IS NOT NULL AND EXISTS (SELECT 1 FROM node_delegations WHERE cid = ? AND root_did = ?)
         ON CONFLICT(root_did, email) DO NOTHING`
      )
      .bind(row.root_did, email, account ? null : row.email_credential_id || "", nowIso, email, cid, row.root_did),
    db
      .prepare(
        `INSERT INTO account_emails (root_did, email, email_credential_id, created_at)
         SELECT ?, ?, ?, ?
          WHERE ? IS NOT NULL AND EXISTS (SELECT 1 FROM node_delegations WHERE cid = ? AND root_did = ?)
         ON CONFLICT(root_did, email) DO NOTHING`
      )
      .bind(row.root_did, row.email, row.email_credential_id || "", nowIso, row.email, cid, row.root_did),
  ]);

  const stored = await db
    .prepare("SELECT root_did FROM node_delegations WHERE cid = ?")
    .bind(cid)
    .first<{ root_did: string }>();
  const used = await db
    .prepare("SELECT delegation_cid FROM start_requests WHERE id = ?")
    .bind(startId)
    .first<{ delegation_cid: string | null }>();

  if (stored?.root_did !== row.root_did || used?.delegation_cid !== cid) {
    if (used && used.delegation_cid !== cid) {
      throw startRequestError(
        410,
        "start_request_used",
        "This start link was already used. Generate a fresh start link from your node.",
        row.node_did
      );
    }
    throw nodeInUse(row.node_did);
  }

  return {
    ok: true,
    cid,
    rootDid: row.root_did,
    nodeDid: row.node_did,
    tosVersion: row.tos_version,
    expiresAt: payload.exp,
  };
}

function delegationJson(row: DelegationRow) {
  return {
    cid: row.cid,
    rootDid: row.root_did,
    nodeDid: row.node_did,
    cacao: row.cacao,
    message: row.siwe_message,
    signature: row.signature,
    attenuation: JSON.parse(row.attenuation_json) as RootAttenuation,
    tosVersion: row.tos_version,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
  };
}

export async function getNodeDelegation(env: Env, nodeDid: string, nowMs = Date.now()) {
  if (!isNodeDid(nodeDid)) {
    throw new ApiError(400, "invalid_node", "Use the node's Ed25519 did:key.");
  }
  const row = await latestDelegationForNode(env.DB, nodeDid, nowMs);
  if (!row) {
    throw new ApiError(
      404,
      "delegation_pending",
      "No approved delegation for this node yet. Open the start link to approve it.",
      { startUrl: startUrl(nodeDid) }
    );
  }
  return delegationJson(row);
}

export async function getDelegation(env: Env, cid: string) {
  const row = await env.DB.prepare(
    `SELECT cid, root_did, node_did, cacao, siwe_message, signature, attenuation_json, tos_version, issued_at, expires_at, revoked_at
       FROM node_delegations WHERE cid = ?`
  )
    .bind(String(cid || ""))
    .first<DelegationRow>();
  if (!row) throw new ApiError(404, "not_found", "No delegation with that CID.");
  return { ...delegationJson(row), revokedAt: row.revoked_at || null };
}
