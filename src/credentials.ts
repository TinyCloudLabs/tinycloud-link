// OpenCredentials verification and pinned issuer set for email proofs at onboarding.

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import {
  canonicalize,
  ed25519PublicKeyFromDidKey,
  fromBase64Url,
  isCanonicalEmailDomain,
  toBase64Url,
} from "@tinycloud/share-envelope";
import { parseIssuerSet } from "@tinycloud/sdk-core/held-credentials";
import type { Env } from "./types.js";

export const CREDENTIAL_ACQUISITION_PROTOCOL = "tinycloud.credentials/acquisition/v1";
export const CREDENTIAL_FORMAT = "vc+sd-jwt";
export const HOLDER_BINDING_DOMAIN = "tinycloud.credentials/holder-binding/v1";
export const PRESENTATION_CLOCK_SKEW_SECONDS = 30;
export const EMAIL_PROOF_STATUS_FRESHNESS_SECONDS = 300;
export const EMAIL_CREDENTIAL_MAX_AGE_SECONDS = 3600;

const DIGEST_RE = /^[A-Za-z0-9_-]{43}$/;
const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const ALLOWED_DID_METHODS = new Set(["key", "pkh", "jwk", "web"]);

export const EMAIL_CREDENTIAL_DESCRIPTOR = Object.freeze({
  type: "tinycloud.credentials/descriptor/v1",
  contractVersion: 1,
  protocol: "tinycloud.credentials/acquisition/v1",
  profile: "tinycloud.email-proof/v1",
  profileVersion: 1,
  display: {
    title: "Email address",
    description: "Prove control of your mailbox",
    consent: "Prove control of your mailbox",
    securityTextLocked: true,
  },
  accessibility: {
    progressLabel: "Credential acquisition progress",
    errorLiveRegion: "assertive",
  },
  theme: {
    tokenVersion: "tinycloud.credentials/tokens/v1",
    allowed: ["accentColor", "fontFamily", "borderRadius"],
  },
  issuer: {
    did: "did:web:issuer.credentials.org",
    origin: "https://witness.credentials.org",
    kid: "did:web:issuer.credentials.org#controller",
  },
  interaction: {
    origin: "https://credentials.org",
    pathTemplate: "/credentials/acquire/{requestId}",
  },
  format: {
    id: "vc+sd-jwt",
    vct: "opencredentials.email/v1",
  },
  claims: [{ name: "email", matching: "normalized_exact", selectiveDisclosure: true }],
  subjectRelationship: "holder_is_subject",
  inputs: [
    {
      id: "email",
      label: "Email address",
      schema: { type: "string", format: "email", minLength: 3, maxLength: 320 },
      prefill: "privacy_hint_only",
      autocomplete: "off",
    },
  ],
  steps: [
    { type: "collect_input", version: 1 },
    { type: "mailbox_otp", version: 1 },
    { type: "holder_signature", version: 1 },
  ],
  holderBinding: {
    required: true,
    alg: "EdDSA",
    domain: "tinycloud.credentials/holder-binding/v1",
    version: 1,
  },
  endpoints: {
    request: "request",
    state: "state",
    challenge: "challenge",
    proof: "proof",
    holderBinding: "holder_binding",
    holderSignature: "holder_signature",
    issue: "issue",
    result: "result",
  },
  lifecycle: {
    requestTtlSeconds: 600,
    challengeTtlSeconds: 300,
    maxProofAttempts: 5,
    challengeConsumption: "atomic_once",
    retry: "bounded",
  },
  status: { type: "none", freshnessSeconds: 300 },
  revocation: { supported: false },
  presentation: {
    stateVersion: "tinycloud.credentials/ux-states/v1",
    states: [
      "collecting",
      "challenging",
      "proving",
      "signing",
      "issuing",
      "verifying",
      "saving",
      "success",
      "recovery",
    ],
  },
});

export function canonicalDigest(value: unknown): string {
  return toBase64Url(sha256(new TextEncoder().encode(canonicalize(value))));
}

export function sha256Base64Url(textOrBytes: string | Uint8Array): string {
  const bytes = typeof textOrBytes === "string" ? new TextEncoder().encode(textOrBytes) : textOrBytes;
  return toBase64Url(sha256(bytes));
}

export const PROFILE_ROWS = Object.freeze({
  "tinycloud.email-proof/v1": Object.freeze({
    profile: "tinycloud.email-proof/v1",
    profileVersion: 1,
    vct: "opencredentials.email/v1",
    descriptorDigest: canonicalDigest(EMAIL_CREDENTIAL_DESCRIPTOR),
    holderBindingDomain: HOLDER_BINDING_DOMAIN,
    disclosableClaims: new Set(["email", "emailDomain"]),
    requiredClaims: ["email"],
    maxAgeSeconds: EMAIL_CREDENTIAL_MAX_AGE_SECONDS,
    statusFreshnessSeconds: EMAIL_PROOF_STATUS_FRESHNESS_SECONDS,
    defaultIssuerDid: "did:web:issuer.credentials.org",
    defaultIssuerKid: "did:web:issuer.credentials.org#controller",
    witnessOrigin: "https://witness.credentials.org",
  }),
});

export interface RawIssuerEntry {
  issuerDid: string;
  kid: string;
  alg: string;
  publicKey: string;
  origin?: string;
  vcts: string[];
  profiles: string[];
  notBefore: string;
  retiredAt: string | null;
  notAfter: string | null;
}

export interface CompiledIssuerEntry {
  readonly issuerDid: string;
  readonly kid: string;
  readonly alg: "EdDSA";
  readonly publicKey: string;
  readonly publicKeyBytes: Uint8Array;
  readonly origin: string;
  readonly vcts: ReadonlySet<string>;
  readonly profiles: ReadonlySet<string>;
  readonly notBefore: string;
  readonly notBeforeMs: number;
  readonly retiredAt: string | null;
  readonly retiredAtMs: number | null;
  readonly notAfter: string | null;
  readonly notAfterMs: number | null;
}

export interface CompiledIssuerSet {
  readonly entries: readonly CompiledIssuerEntry[];
  resolvePinnedIssuer(issuerDid: string, kid: string): CompiledIssuerEntry | null;
}

export const DEFAULT_PINNED_ISSUER_SET_RAW = Object.freeze({
  format: "tinycloud.credentials-issuers/v1",
  version: 1,
  issuers: [
    {
      issuerDid: "did:web:issuer.credentials.org",
      kid: "did:web:issuer.credentials.org#controller",
      alg: "EdDSA",
      publicKey: "eEJI4xEobto4HtQ7Pg9R1vBOwcpfGRTlXDG5QfqLnGQ",
      origin: "https://witness.credentials.org",
      vcts: ["opencredentials.email/v1", "opencredentials.x-verification/v2"],
      profiles: [
        "tinycloud.email-domain-proof/v1",
        "tinycloud.email-proof/v1",
        "tinycloud.email-held/v1",
        "tinycloud.x-verification/v2",
      ],
      notBefore: "2020-01-01T00:00:00Z",
      retiredAt: null,
      notAfter: "2100-01-01T00:00:00Z",
    },
  ] as RawIssuerEntry[],
});

export class PolicyEngineError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 403) {
    super(message);
    this.name = "PolicyEngineError";
    this.code = code;
    this.status = status;
  }
}

export function checkDidMethodAllowed(did: unknown): boolean {
  if (typeof did !== "string" || !did.startsWith("did:")) return false;
  const parts = did.split(":");
  if (parts.length < 3 || !ALLOWED_DID_METHODS.has(parts[1])) return false;
  if (parts[1] === "pkh") {
    return parts[2] === "eip155" && parts.length >= 5;
  }
  if (parts[1] === "web") {
    const host = parts[2] || "";
    return parts.length === 3 && host === host.toLowerCase() && isCanonicalEmailDomain(host);
  }
  if (parts[1] === "key") {
    try {
      return ed25519PublicKeyFromDidKey(did).length === 32;
    } catch {
      return false;
    }
  }
  return parts[1] === "jwk" && parts[2].length > 0;
}

function parseRfc3339Utc(value: unknown, label: string): number {
  if (typeof value !== "string" || !RFC3339_UTC_RE.test(value)) {
    throw new PolicyEngineError("invalid_timestamp", `${label} must be RFC 3339 UTC ending in Z`, 400);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new PolicyEngineError("invalid_timestamp", `${label} is not a valid timestamp`, 400);
  }
  return ms;
}

export function buildPinnedIssuerSet(
  rawSet: { format: string; version: number; issuers: RawIssuerEntry[] } = DEFAULT_PINNED_ISSUER_SET_RAW
): CompiledIssuerSet {
  if (
    !rawSet ||
    typeof rawSet !== "object" ||
    rawSet.format !== "tinycloud.credentials-issuers/v1" ||
    rawSet.version !== 1 ||
    !Array.isArray(rawSet.issuers) ||
    rawSet.issuers.length === 0
  ) {
    throw new PolicyEngineError("issuer_set_invalid", "Issuer set format is invalid", 500);
  }

  const byPair = new Map<string, CompiledIssuerEntry>();
  const seenKids = new Set<string>();
  const entries: CompiledIssuerEntry[] = [];

  for (const item of rawSet.issuers) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer entry is invalid", 500);
    }
    const { issuerDid, kid, alg, publicKey, vcts, profiles, notBefore, retiredAt, notAfter, origin } = item;
    if (!checkDidMethodAllowed(issuerDid) || !issuerDid.startsWith("did:web:")) {
      throw new PolicyEngineError("issuer_set_invalid", `Issuer DID ${String(issuerDid)} is not allow-listed`, 500);
    }
    if (typeof kid !== "string" || !kid.startsWith(`${issuerDid}#`) || kid.length <= issuerDid.length + 1) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer kid must be issuerDid#fragment", 500);
    }
    if (seenKids.has(kid)) {
      throw new PolicyEngineError("issuer_set_invalid", `Duplicate issuer kid: ${kid}`, 500);
    }
    seenKids.add(kid);
    if (alg !== "EdDSA" || typeof publicKey !== "string") {
      throw new PolicyEngineError("issuer_set_invalid", "Only EdDSA Ed25519 issuers are supported", 500);
    }
    let publicKeyBytes: Uint8Array;
    try {
      publicKeyBytes = fromBase64Url(publicKey);
    } catch {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer public key is not valid base64url", 500);
    }
    if (publicKeyBytes.length !== 32) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer Ed25519 public key must be 32 bytes", 500);
    }
    if (!Array.isArray(vcts) || vcts.length === 0 || vcts.some((v) => typeof v !== "string" || !v)) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer vcts must be non-empty", 500);
    }
    if (!Array.isArray(profiles) || profiles.length === 0 || profiles.some((p) => typeof p !== "string" || !p)) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer profiles must be non-empty", 500);
    }
    const notBeforeMs = parseRfc3339Utc(notBefore, "issuer.notBefore");
    const retiredAtMs =
      retiredAt === null || retiredAt === undefined ? null : parseRfc3339Utc(retiredAt, "issuer.retiredAt");
    const notAfterMs =
      notAfter === null || notAfter === undefined ? null : parseRfc3339Utc(notAfter, "issuer.notAfter");
    if (retiredAtMs !== null && notAfterMs !== null && retiredAtMs > notAfterMs) {
      throw new PolicyEngineError("issuer_set_invalid", "Issuer retiredAt cannot exceed notAfter", 500);
    }
    const entry: CompiledIssuerEntry = Object.freeze({
      issuerDid,
      kid,
      alg: "EdDSA",
      publicKey,
      publicKeyBytes,
      origin: typeof origin === "string" ? origin : "https://witness.credentials.org",
      vcts: new Set(vcts),
      profiles: new Set(profiles),
      notBefore,
      notBeforeMs,
      retiredAt: retiredAt ?? null,
      retiredAtMs,
      notAfter: notAfter ?? null,
      notAfterMs,
    });
    byPair.set(`${issuerDid}\0${kid}`, entry);
    entries.push(entry);
  }

  return Object.freeze({
    entries,
    resolvePinnedIssuer(issuerDid: string, kid: string): CompiledIssuerEntry | null {
      if (!checkDidMethodAllowed(issuerDid)) return null;
      return byPair.get(`${issuerDid}\0${kid}`) || null;
    },
  });
}

export const DEFAULT_PINNED_ISSUER_SET = buildPinnedIssuerSet(DEFAULT_PINNED_ISSUER_SET_RAW);

export function loadIssuerSet(env?: Pick<Env, "EXTRA_TRUSTED_ISSUERS_JSON">): CompiledIssuerSet {
  if (!env?.EXTRA_TRUSTED_ISSUERS_JSON) return DEFAULT_PINNED_ISSUER_SET;
  const extra = JSON.parse(env.EXTRA_TRUSTED_ISSUERS_JSON) as
    | RawIssuerEntry[]
    | { issuers?: RawIssuerEntry[] };
  const extraEntries = Array.isArray(extra)
    ? extra
    : Array.isArray(extra?.issuers)
      ? extra.issuers
      : [];
  return buildPinnedIssuerSet({
    format: "tinycloud.credentials-issuers/v1",
    version: 1,
    issuers: [...DEFAULT_PINNED_ISSUER_SET_RAW.issuers, ...extraEntries],
  });
}

export function toHeldIssuerSet(issuerSet: CompiledIssuerSet = DEFAULT_PINNED_ISSUER_SET) {
  const entries = (issuerSet?.entries || []).map((e) => ({
    issuerDid: e.issuerDid,
    kid: e.kid,
    alg: e.alg,
    publicKey: e.publicKey,
    vcts: Array.from(e.vcts),
    profiles: Array.from(e.profiles),
    notBefore: e.notBefore,
    retiredAt: e.retiredAt,
    notAfter: e.notAfter,
  }));
  return parseIssuerSet(
    {
      format: "tinycloud.credentials-issuers/v1",
      version: 1,
      issuers: entries,
    },
    { didMethods: { issuer: ["web"] } }
  );
}

function decodeBase64UrlText(segment: string, label: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(segment));
  } catch {
    throw new PolicyEngineError("malformed_json", `${label} is not valid UTF-8 base64url`, 400);
  }
}

export function parseStrictJson(text: string, label = "JSON"): unknown {
  if (typeof text !== "string" || text.length === 0) {
    throw new PolicyEngineError("malformed_json", `${label} is empty`, 400);
  }
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos++;
      else break;
    }
  }

  function parseString(): string {
    if (text[pos] !== '"') throw new PolicyEngineError("malformed_json", `${label} expected string`, 400);
    const start = pos;
    pos++;
    while (pos < len) {
      const ch = text[pos];
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos++;
        try {
          return JSON.parse(text.slice(start, pos)) as string;
        } catch {
          throw new PolicyEngineError("malformed_json", `${label} invalid string`, 400);
        }
      }
      if (text.charCodeAt(pos) < 0x20) {
        throw new PolicyEngineError("malformed_json", `${label} control character in string`, 400);
      }
      pos++;
    }
    throw new PolicyEngineError("malformed_json", `${label} unterminated string`, 400);
  }

  function parseValue(depth: number): unknown {
    if (depth > 32) throw new PolicyEngineError("malformed_json", `${label} too deeply nested`, 400);
    skipWs();
    if (pos >= len) throw new PolicyEngineError("malformed_json", `${label} unexpected end`, 400);
    const ch = text[pos];
    if (ch === "{") {
      pos++;
      skipWs();
      const seen = Object.create(null) as Record<string, boolean>;
      const result: Record<string, unknown> = {};
      if (text[pos] === "}") {
        pos++;
        return result;
      }
      for (;;) {
        skipWs();
        const key = parseString();
        if (key in seen) {
          throw new PolicyEngineError("duplicate_json_key", `${label} contains duplicate key "${key}"`, 403);
        }
        seen[key] = true;
        skipWs();
        if (text[pos] !== ":") throw new PolicyEngineError("malformed_json", `${label} expected ':'`, 400);
        pos++;
        const val = parseValue(depth + 1);
        Object.defineProperty(result, key, { value: val, enumerable: true, writable: true, configurable: true });
        skipWs();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "}") {
          pos++;
          return result;
        }
        throw new PolicyEngineError("malformed_json", `${label} expected ',' or '}'`, 400);
      }
    }
    if (ch === "[") {
      pos++;
      skipWs();
      const arr: unknown[] = [];
      if (text[pos] === "]") {
        pos++;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === "]") {
          pos++;
          return arr;
        }
        throw new PolicyEngineError("malformed_json", `${label} expected ',' or ']'`, 400);
      }
    }
    if (ch === '"') return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(pos));
    if (numMatch) {
      pos += numMatch[0].length;
      const num = Number(numMatch[0]);
      if (!Number.isFinite(num)) throw new PolicyEngineError("malformed_json", `${label} non-finite number`, 400);
      return num;
    }
    throw new PolicyEngineError("malformed_json", `${label} unexpected token`, 400);
  }

  const parsed = parseValue(0);
  skipWs();
  if (pos !== len) throw new PolicyEngineError("malformed_json", `${label} trailing characters`, 400);
  return parsed;
}

function exactKeys(value: unknown, expectedKeys: readonly string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new PolicyEngineError("credential_envelope_invalid", `${label} must be an object`, 403);
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.length || expectedKeys.some((k) => !Object.prototype.hasOwnProperty.call(obj, k))) {
    throw new PolicyEngineError("credential_envelope_invalid", `${label} fields are invalid`, 403);
  }
  return obj;
}

export function verifyOpenCredentialsCredential({
  envelope,
  requirement,
  projection,
  issuerSet,
  expectedHolderDid,
  nowMs = Date.now(),
}: {
  envelope: unknown;
  requirement: { claims: Record<string, string>; maxAgeSeconds?: number };
  projection: {
    profile: { id: string; version: number };
    credentialType: { id: string; version: number };
    issuerDid: string;
    issuerKid: string;
    descriptorDigest: string;
  };
  issuerSet: CompiledIssuerSet;
  expectedHolderDid: string;
  nowMs?: number;
}) {
  const env = exactKeys(
    envelope,
    [
      "type",
      "version",
      "protocol",
      "profile",
      "credentialType",
      "schema",
      "format",
      "issuerDid",
      "issuerKid",
      "subjectDid",
      "holderDid",
      "claims",
      "claimsDigest",
      "descriptorDigest",
      "credentialId",
      "issuedAt",
      "notBefore",
      "expiresAt",
      "status",
      "credential",
    ],
    "credential"
  );

  if (
    env.type !== "OpenCredentialsIssuedCredential" ||
    env.version !== 1 ||
    env.protocol !== CREDENTIAL_ACQUISITION_PROTOCOL ||
    env.format !== CREDENTIAL_FORMAT ||
    canonicalize(env.profile) !== canonicalize(projection.profile) ||
    canonicalize(env.credentialType) !== canonicalize(projection.credentialType) ||
    env.schema !== projection.credentialType.id ||
    env.issuerDid !== projection.issuerDid ||
    env.issuerKid !== projection.issuerKid ||
    env.subjectDid !== expectedHolderDid ||
    env.holderDid !== expectedHolderDid ||
    env.descriptorDigest !== projection.descriptorDigest
  ) {
    throw new PolicyEngineError("credential_envelope_invalid", "Credential envelope does not match policy commitment", 403);
  }

  const status = env.status as Record<string, unknown>;
  if (
    !status ||
    typeof status !== "object" ||
    Array.isArray(status) ||
    Object.keys(status).length !== 2 ||
    status.method !== "none" ||
    typeof status.freshnessSeconds !== "number" ||
    !Number.isSafeInteger(status.freshnessSeconds) ||
    status.freshnessSeconds <= 0
  ) {
    throw new PolicyEngineError("credential_status_invalid", "Credential status contract is invalid", 403);
  }

  const sdJwt = env.credential;
  if (typeof sdJwt !== "string" || sdJwt.length === 0 || sdJwt.length > 65536) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT credential is invalid", 403);
  }

  if (!sdJwt.endsWith("~")) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT must end with '~' and carry no KB-JWT suffix", 403);
  }

  const sdParts = sdJwt.slice(0, -1).split("~");
  const compactJwt = sdParts[0];
  const disclosures = sdParts.slice(1);
  if (disclosures.some((d) => d.length === 0)) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT contains empty disclosure", 403);
  }

  const jwtParts = compactJwt.split(".");
  if (jwtParts.length !== 3 || jwtParts.some((p) => p.length === 0)) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT compact JWS is malformed", 403);
  }

  const header = parseStrictJson(decodeBase64UrlText(jwtParts[0], "SD-JWT header"), "SD-JWT header") as Record<
    string,
    unknown
  >;
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT header must be a JSON object", 403);
  }
  if (header.alg !== "EdDSA") {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT alg must be EdDSA", 403);
  }
  if (header.typ !== undefined && header.typ !== "vc+sd-jwt") {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT typ must be vc+sd-jwt", 403);
  }
  if (header.kid !== undefined && header.kid !== env.issuerKid) {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT header kid mismatch", 403);
  }

  const lookupKid = typeof header.kid === "string" ? header.kid : String(env.issuerKid);
  if (!checkDidMethodAllowed(projection.issuerDid)) {
    throw new PolicyEngineError("issuer_not_allowed", "Issuer DID method is not allow-listed", 403);
  }
  const issuer = issuerSet.resolvePinnedIssuer(projection.issuerDid, lookupKid);
  if (!issuer) {
    throw new PolicyEngineError("credential_issuer_untrusted", "Credential issuer is not in pinned issuer set", 403);
  }

  const profileRow = PROFILE_ROWS[projection.profile.id as keyof typeof PROFILE_ROWS];
  if (
    !profileRow ||
    profileRow.vct !== projection.credentialType.id ||
    !issuer.profiles.has(profileRow.profile) ||
    !issuer.vcts.has(profileRow.vct)
  ) {
    throw new PolicyEngineError("credential_issuer_untrusted", "Issuer is not authorized for this profile", 403);
  }

  if (nowMs < issuer.notBeforeMs) {
    throw new PolicyEngineError("credential_issuer_not_yet_valid", "Issuer key is not yet valid", 403);
  }
  if (issuer.notAfterMs !== null && nowMs >= issuer.notAfterMs) {
    throw new PolicyEngineError("credential_issuer_stopped", "Issuer key has been stopped", 403);
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(jwtParts[2]);
  } catch {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT signature encoding is invalid", 403);
  }
  if (sigBytes.length !== 64) {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT signature length is invalid", 403);
  }
  const signingInput = new TextEncoder().encode(`${jwtParts[0]}.${jwtParts[1]}`);
  let sigOk = false;
  try {
    sigOk = ed25519.verify(sigBytes, signingInput, issuer.publicKeyBytes, { zip215: false });
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    throw new PolicyEngineError("credential_signature_invalid", "SD-JWT issuer signature is invalid", 403);
  }

  const payload = parseStrictJson(decodeBase64UrlText(jwtParts[1], "SD-JWT payload"), "SD-JWT payload") as Record<
    string,
    unknown
  >;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT payload must be a JSON object", 403);
  }

  if (
    typeof payload.iat !== "number" ||
    typeof payload.nbf !== "number" ||
    typeof payload.exp !== "number" ||
    !Number.isSafeInteger(payload.iat) ||
    !Number.isSafeInteger(payload.nbf) ||
    !Number.isSafeInteger(payload.exp)
  ) {
    throw new PolicyEngineError("credential_time_invalid", "SD-JWT iat/nbf/exp must be integer seconds", 403);
  }
  const iatMs = payload.iat * 1000;
  const nbfMs = payload.nbf * 1000;
  const expMs = payload.exp * 1000;
  if (iatMs < issuer.notBeforeMs) {
    throw new PolicyEngineError("credential_issuer_not_yet_valid", "Credential was issued before issuer key validity", 403);
  }
  if (issuer.retiredAtMs !== null && iatMs >= issuer.retiredAtMs) {
    throw new PolicyEngineError("credential_issuer_retired", "Credential was issued after issuer key retirement", 403);
  }

  if (
    payload._sd_alg !== "sha-256" ||
    !Array.isArray(payload._sd) ||
    payload._sd.length === 0 ||
    payload._sd.some((d) => typeof d !== "string" || !DIGEST_RE.test(d))
  ) {
    throw new PolicyEngineError("credential_invalid", "SD-JWT _sd registry is invalid", 403);
  }
  const signedSdSet = new Set(payload._sd as string[]);
  const usedDigests = new Set<string>();
  const disclosed: Record<string, unknown> = { ...payload };
  const disclosedClaimsOnly: Record<string, unknown> = {};

  for (const rawDisclosure of disclosures) {
    const dHash = sha256Base64Url(rawDisclosure);
    if (!signedSdSet.has(dHash) || usedDigests.has(dHash)) {
      throw new PolicyEngineError("credential_disclosure_invalid", "SD-JWT disclosure digest is unsigned or duplicated", 403);
    }
    usedDigests.add(dHash);
    const parsedDisclosure = parseStrictJson(
      decodeBase64UrlText(rawDisclosure, "SD-JWT disclosure"),
      "SD-JWT disclosure"
    );
    if (
      !Array.isArray(parsedDisclosure) ||
      parsedDisclosure.length !== 3 ||
      typeof parsedDisclosure[0] !== "string" ||
      parsedDisclosure[0].length === 0 ||
      typeof parsedDisclosure[1] !== "string" ||
      parsedDisclosure[1].length === 0
    ) {
      throw new PolicyEngineError("credential_disclosure_invalid", "SD-JWT disclosure tuple is malformed", 403);
    }
    const claimName = parsedDisclosure[1];
    const claimValue = parsedDisclosure[2];
    if (!profileRow.disclosableClaims.has(claimName)) {
      throw new PolicyEngineError(
        "credential_disclosure_invalid",
        `Disclosure claim "${claimName}" is not permitted for profile`,
        403
      );
    }
    if (Object.prototype.hasOwnProperty.call(disclosed, claimName)) {
      throw new PolicyEngineError(
        "credential_disclosure_invalid",
        `Disclosure claim "${claimName}" collides with an existing claim`,
        403
      );
    }
    disclosed[claimName] = claimValue;
    disclosedClaimsOnly[claimName] = claimValue;
  }

  const binding = disclosed.holderBinding as Record<string, unknown> | undefined;
  if (
    disclosed.iss !== issuer.issuerDid ||
    disclosed.sub !== expectedHolderDid ||
    disclosed.vct !== profileRow.vct ||
    disclosed.profile !== profileRow.profile ||
    disclosed.profileVersion !== profileRow.profileVersion ||
    disclosed.descriptorDigest !== projection.descriptorDigest ||
    !binding ||
    typeof binding !== "object" ||
    Array.isArray(binding) ||
    Object.keys(binding).length !== 2 ||
    binding.did !== expectedHolderDid ||
    binding.signingDomain !== profileRow.holderBindingDomain
  ) {
    throw new PolicyEngineError("credential_holder_binding_invalid", "Signed credential claims or holder binding mismatch", 403);
  }

  if (typeof disclosed.jti !== "string" || disclosed.jti.length === 0 || disclosed.jti !== env.credentialId) {
    throw new PolicyEngineError("credential_invalid", "Credential jti does not match envelope credentialId", 403);
  }

  const envIssuedMs = parseRfc3339Utc(env.issuedAt, "credential.issuedAt");
  const envNotBeforeMs = parseRfc3339Utc(env.notBefore, "credential.notBefore");
  const envExpiresMs = parseRfc3339Utc(env.expiresAt, "credential.expiresAt");
  if (
    Math.floor(envIssuedMs / 1000) !== payload.iat ||
    Math.floor(envNotBeforeMs / 1000) !== payload.nbf ||
    Math.floor(envExpiresMs / 1000) !== payload.exp
  ) {
    throw new PolicyEngineError("credential_time_invalid", "Credential envelope timestamps disagree with signed JWT", 403);
  }
  if (
    iatMs > nowMs + PRESENTATION_CLOCK_SKEW_SECONDS * 1000 ||
    nbfMs > nowMs + PRESENTATION_CLOCK_SKEW_SECONDS * 1000 ||
    nowMs >= expMs ||
    expMs <= iatMs
  ) {
    throw new PolicyEngineError("credential_expired", "Credential is expired or not yet valid", 403);
  }
  const effectiveMaxAgeSec = Math.min(
    requirement.maxAgeSeconds ?? profileRow.maxAgeSeconds,
    profileRow.statusFreshnessSeconds
  );
  if (nowMs - iatMs > effectiveMaxAgeSec * 1000) {
    throw new PolicyEngineError("credential_stale", "Credential exceeds profile freshness window", 403);
  }

  const envClaims = env.claims as Record<string, unknown>;
  if (!envClaims || typeof envClaims !== "object" || Array.isArray(envClaims)) {
    throw new PolicyEngineError("credential_claims_invalid", "Credential envelope claims are invalid", 403);
  }
  if (canonicalDigest(envClaims) !== env.claimsDigest) {
    throw new PolicyEngineError("credential_claims_invalid", "Credential claimsDigest mismatch", 403);
  }

  for (const [claimName, expectedValue] of Object.entries(requirement.claims)) {
    if (disclosedClaimsOnly[claimName] !== expectedValue || envClaims[claimName] !== expectedValue) {
      throw new PolicyEngineError(
        "credential_requirement_not_satisfied",
        `Credential claim "${claimName}" does not satisfy policy requirement`,
        403
      );
    }
  }

  return {
    credentialId: disclosed.jti,
    credentialDigest: sha256Base64Url(sdJwt),
    issuerDid: issuer.issuerDid,
    issuerKid: issuer.kid,
    holderDid: expectedHolderDid,
    profile: profileRow.profile,
    claims: disclosedClaimsOnly,
    issuedAt: env.issuedAt,
    expiresAt: env.expiresAt,
  };
}

export function randomHex(byteLength = 16): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomBase64Url(byteLength = 16): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}
