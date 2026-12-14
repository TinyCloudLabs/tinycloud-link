// Pure WebCrypto ACME v2 (RFC 8555) DNS-01 client for Cloudflare Workers.
// Uses ECDSA P-256 (ES256) via crypto.subtle, stores the account JWK in D1 (`acme_accounts`),
// proves DNS-01 via DnsProvider + DoH propagation, and parses leaf `notAfter` via @peculiar/x509.

import * as x509 from "@peculiar/x509";
import { toBase64Url } from "@tinycloud/share-envelope";
import type { DnsProvider } from "./dns/provider.js";
import { waitForTxtPropagation } from "./dns/propagation.js";

export const LETSENCRYPT_DIRECTORY_URL = "https://acme-v02.api.letsencrypt.org/directory";
export const LETSENCRYPT_STAGING_DIRECTORY_URL = "https://acme-staging-v02.api.letsencrypt.org/directory";

const DEFAULT_POLL_INTERVAL_MS = 1_500;
const DEFAULT_MAX_POLL_ATTEMPTS = 30;

export interface AcmeIssueResult {
  certChainPem: string;
  notAfter: string;
}

export interface AcmeIssuer {
  issueCertificate(params: { csrPem: string; domain: string }): Promise<AcmeIssueResult>;
}

interface AcmeDirectory {
  newNonce: string;
  newAccount: string;
  newOrder: string;
}

interface AcmeChallenge {
  type: string;
  url: string;
  status: string;
  token: string;
  error?: unknown;
}

interface AcmeAuthorization {
  identifier: { type: string; value: string };
  status: string;
  challenges: AcmeChallenge[];
}

interface AcmeOrder {
  status: string;
  identifiers: Array<{ type: string; value: string }>;
  authorizations: string[];
  finalize: string;
  certificate?: string;
  error?: unknown;
}

interface PublicEcJwk {
  crv: "P-256";
  kty: "EC";
  x: string;
  y: string;
}

interface PrivateEcJwk extends PublicEcJwk {
  d: string;
  ext?: boolean;
  key_ops?: string[];
}

export interface WebCryptoAcmeIssuerOptions {
  db: D1Database;
  dnsProvider: DnsProvider;
  directoryUrl?: string;
  email?: string;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
  checkPropagation?: (recordName: string, expectedValue: string) => Promise<void>;
}

function encodeUtf8(value: string): Uint8Array<ArrayBuffer> {
  const bytes = new TextEncoder().encode(value);
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function pemCsrToDerBase64Url(csrPem: string): string {
  const b64 = csrPem
    .replace(/-----BEGIN CERTIFICATE REQUEST-----/g, "")
    .replace(/-----END CERTIFICATE REQUEST-----/g, "")
    .replace(/\s+/g, "");
  if (!b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new Error("invalid PEM CSR");
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return toBase64Url(bytes);
}

function extractLeafNotAfter(certChainPem: string): string {
  const leafEnd = certChainPem.indexOf("-----END CERTIFICATE-----");
  const leafPem =
    leafEnd === -1
      ? certChainPem
      : certChainPem.slice(0, leafEnd + "-----END CERTIFICATE-----".length);
  const cert = new x509.X509Certificate(leafPem);
  return cert.notAfter.toISOString();
}

async function computeJwkThumbprint(jwk: PublicEcJwk): Promise<string> {
  // RFC 7638 canonical JSON order for EC P-256: crv, kty, x, y
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const digest = await crypto.subtle.digest("SHA-256", encodeUtf8(canonical));
  return toBase64Url(new Uint8Array(digest));
}

async function dns01TxtValue(token: string, jwkThumbprint: string): Promise<string> {
  const keyAuth = `${token}.${jwkThumbprint}`;
  const digest = await crypto.subtle.digest("SHA-256", encodeUtf8(keyAuth));
  return toBase64Url(new Uint8Array(digest));
}

export class WebCryptoAcmeIssuer implements AcmeIssuer {
  private readonly directoryUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly pollIntervalMs: number;
  private readonly maxPollAttempts: number;
  private currentNonce: string | null = null;
  private directoryCache: AcmeDirectory | null = null;

  constructor(private readonly opts: WebCryptoAcmeIssuerOptions) {
    this.directoryUrl = opts.directoryUrl || LETSENCRYPT_DIRECTORY_URL;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.sleepImpl = opts.sleep ?? defaultSleep;
    this.pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.maxPollAttempts = opts.maxPollAttempts ?? DEFAULT_MAX_POLL_ATTEMPTS;
  }

  private async getDirectory(): Promise<AcmeDirectory> {
    if (this.directoryCache) return this.directoryCache;
    const res = await this.fetchImpl(this.directoryUrl, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`ACME directory fetch failed (${res.status})`);
    }
    const dir = (await res.json()) as AcmeDirectory;
    if (!dir.newNonce || !dir.newAccount || !dir.newOrder) {
      throw new Error("ACME directory response missing required endpoints");
    }
    this.directoryCache = dir;
    return dir;
  }

  private captureNonce(res: Response): void {
    const nonce = res.headers.get("Replay-Nonce") ?? res.headers.get("replay-nonce");
    if (nonce) this.currentNonce = nonce;
  }

  private async takeNonce(directory: AcmeDirectory): Promise<string> {
    if (this.currentNonce) {
      const n = this.currentNonce;
      this.currentNonce = null;
      return n;
    }
    const res = await this.fetchImpl(directory.newNonce, { method: "HEAD" });
    this.captureNonce(res);
    const nonce = this.currentNonce;
    this.currentNonce = null;
    if (!nonce) {
      throw new Error("ACME newNonce did not return Replay-Nonce");
    }
    return nonce;
  }

  private async loadOrCreateAccountKey(): Promise<{
    privateKey: CryptoKey;
    publicJwk: PublicEcJwk;
    accountUrl: string | null;
  }> {
    const row = await this.opts.db
      .prepare("SELECT directory_url, account_url, jwk_json FROM acme_accounts WHERE id = 1")
      .first<{ directory_url: string; account_url: string; jwk_json: string }>();

    if (row) {
      const jwk = JSON.parse(row.jwk_json) as PrivateEcJwk;
      const privateKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign"]
      );
      const publicJwk: PublicEcJwk = { crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y };
      const accountUrl = row.directory_url === this.directoryUrl && row.account_url ? row.account_url : null;
      return { privateKey, publicJwk, accountUrl };
    }

    const pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
    const exported = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as PrivateEcJwk;
    const storable: PrivateEcJwk = {
      kty: "EC",
      crv: "P-256",
      x: exported.x,
      y: exported.y,
      d: exported.d,
    };
    const nowIso = new Date().toISOString();
    await this.opts.db
      .prepare(
        `INSERT INTO acme_accounts (id, directory_url, account_url, jwk_json, created_at, updated_at)
         VALUES (1, ?, '', ?, ?, ?)
         ON CONFLICT(id) DO NOTHING`
      )
      .bind(this.directoryUrl, JSON.stringify(storable), nowIso, nowIso)
      .run();

    // Re-read in case of concurrent first-boot insert
    const stored = await this.opts.db
      .prepare("SELECT directory_url, account_url, jwk_json FROM acme_accounts WHERE id = 1")
      .first<{ directory_url: string; account_url: string; jwk_json: string }>();
    const finalJwk = stored ? (JSON.parse(stored.jwk_json) as PrivateEcJwk) : storable;
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      finalJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"]
    );
    const publicJwk: PublicEcJwk = { crv: "P-256", kty: "EC", x: finalJwk.x, y: finalJwk.y };
    const accountUrl =
      stored && stored.directory_url === this.directoryUrl && stored.account_url ? stored.account_url : null;
    return { privateKey, publicJwk, accountUrl };
  }

  private async signedPost(
    directory: AcmeDirectory,
    url: string,
    payload: unknown | null,
    auth: { privateKey: CryptoKey; publicJwk?: PublicEcJwk; kid?: string },
    extraHeaders: Record<string, string> = {}
  ): Promise<Response> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const nonce = await this.takeNonce(directory);
      const protectedHeader: Record<string, unknown> = auth.kid
        ? { alg: "ES256", kid: auth.kid, nonce, url }
        : { alg: "ES256", jwk: auth.publicJwk, nonce, url };

      const protectedB64 = toBase64Url(encodeUtf8(JSON.stringify(protectedHeader)));
      const payloadB64 = payload === null ? "" : toBase64Url(encodeUtf8(JSON.stringify(payload)));
      const sigBuffer = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        auth.privateKey,
        encodeUtf8(`${protectedB64}.${payloadB64}`)
      );
      const signatureB64 = toBase64Url(new Uint8Array(sigBuffer));

      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/jose+json",
          ...extraHeaders,
        },
        body: JSON.stringify({
          protected: protectedB64,
          payload: payloadB64,
          signature: signatureB64,
        }),
      });
      this.captureNonce(res);

      if (res.status === 400 && attempt === 0) {
        const cloneText = await res.clone().text().catch(() => "");
        try {
          const parsedErr = JSON.parse(cloneText) as { type?: string };
          if (parsedErr.type === "urn:ietf:params:acme:error:badNonce") {
            continue;
          }
        } catch {
          // Not JSON; fall through
        }
      }

      if (!res.ok) {
        const errBody = await res.text().catch(() => "");
        throw new Error(`ACME POST ${url} failed (${res.status}): ${errBody}`);
      }
      return res;
    }

    throw new Error(`ACME POST ${url} failed after badNonce retry`);
  }

  private async ensureAccountUrl(
    directory: AcmeDirectory,
    account: { privateKey: CryptoKey; publicJwk: PublicEcJwk; accountUrl: string | null }
  ): Promise<string> {
    if (account.accountUrl) return account.accountUrl;

    const payload: Record<string, unknown> = { termsOfServiceAgreed: true };
    if (this.opts.email) {
      payload.contact = [`mailto:${this.opts.email}`];
    }

    const res = await this.signedPost(directory, directory.newAccount, payload, {
      privateKey: account.privateKey,
      publicJwk: account.publicJwk,
    });
    const location = res.headers.get("Location") ?? res.headers.get("location");
    if (!location) {
      throw new Error("ACME newAccount response missing Location header");
    }

    await this.opts.db
      .prepare("UPDATE acme_accounts SET directory_url = ?, account_url = ?, updated_at = ? WHERE id = 1")
      .bind(this.directoryUrl, location, new Date().toISOString())
      .run();

    return location;
  }

  private async pollUntilValid<T extends { status: string; error?: unknown }>(
    directory: AcmeDirectory,
    url: string,
    auth: { privateKey: CryptoKey; kid: string },
    label: string
  ): Promise<T> {
    for (let i = 0; i < this.maxPollAttempts; i++) {
      const res = await this.signedPost(directory, url, null, auth);
      const data = (await res.json()) as T;
      if (data.status === "valid") return data;
      if (data.status === "invalid") {
        throw new Error(`ACME ${label} became invalid: ${JSON.stringify(data.error ?? data)}`);
      }
      if (i + 1 < this.maxPollAttempts) {
        await this.sleepImpl(this.pollIntervalMs);
      }
    }
    throw new Error(`ACME ${label} timed out waiting for valid status`);
  }

  async issueCertificate({ csrPem, domain }: { csrPem: string; domain: string }): Promise<AcmeIssueResult> {
    const directory = await this.getDirectory();
    const account = await this.loadOrCreateAccountKey();
    const kid = await this.ensureAccountUrl(directory, account);
    const jwkThumbprint = await computeJwkThumbprint(account.publicJwk);

    const orderRes = await this.signedPost(
      directory,
      directory.newOrder,
      { identifiers: [{ type: "dns", value: domain }] },
      { privateKey: account.privateKey, kid }
    );
    const orderUrl = orderRes.headers.get("Location") ?? orderRes.headers.get("location") ?? "";
    const order = (await orderRes.json()) as AcmeOrder;
    if (!orderUrl && !order.finalize) {
      throw new Error("ACME newOrder response missing order URL and finalize URL");
    }

    if (!Array.isArray(order.authorizations) || order.authorizations.length !== 1) {
      const count = Array.isArray(order.authorizations) ? order.authorizations.length : 0;
      throw new Error(`ACME order returned ${count} authorizations; expected exactly 1 for ${domain}`);
    }
    const [authzUrl] = order.authorizations;

    const cleanups: Array<() => Promise<void>> = [];
    try {
      const authzRes = await this.signedPost(directory, authzUrl, null, {
        privateKey: account.privateKey,
        kid,
      });
      const authz = (await authzRes.json()) as AcmeAuthorization;
      if (authz.identifier?.type !== "dns" || authz.identifier?.value !== domain) {
        throw new Error(
          `ACME authorization identifier mismatch: expected dns:${domain}, got ${authz.identifier?.type ?? "unknown"}:${authz.identifier?.value ?? "unknown"}`
        );
      }

      if (authz.status !== "valid") {
        const challenge = authz.challenges.find((item) => item.type === "dns-01");
        if (!challenge) {
          throw new Error(`no dns-01 challenge offered for ${domain}`);
        }

        const txtValue = await dns01TxtValue(challenge.token, jwkThumbprint);
        const recordName = `_acme-challenge.${domain}`;
        const record = await this.opts.dnsProvider.createTxtRecord(recordName, txtValue);
        cleanups.push(() => this.opts.dnsProvider.deleteTxtRecord(recordName, record.id));

        await (this.opts.checkPropagation ?? waitForTxtPropagation)(recordName, txtValue);

        await this.signedPost(directory, challenge.url, {}, { privateKey: account.privateKey, kid });
        await this.pollUntilValid<AcmeAuthorization>(
          directory,
          authzUrl,
          { privateKey: account.privateKey, kid },
          "authorization"
        );
      }

      const derCsr = pemCsrToDerBase64Url(csrPem);
      const finalizeRes = await this.signedPost(
        directory,
        order.finalize,
        { csr: derCsr },
        { privateKey: account.privateKey, kid }
      );
      let finalized = (await finalizeRes.json()) as AcmeOrder;
      if (finalized.status !== "valid" || !finalized.certificate) {
        const pollTarget = orderUrl || finalizeRes.headers.get("Location") || finalizeRes.headers.get("location");
        if (!pollTarget) {
          throw new Error("ACME order pending without Location URL");
        }
        finalized = await this.pollUntilValid<AcmeOrder>(
          directory,
          pollTarget,
          { privateKey: account.privateKey, kid },
          "order"
        );
      }
      if (!finalized.certificate) {
        throw new Error("ACME valid order missing certificate URL");
      }

      const certRes = await this.signedPost(
        directory,
        finalized.certificate,
        null,
        { privateKey: account.privateKey, kid },
        { Accept: "application/pem-certificate-chain" }
      );
      const certChainPem = await certRes.text();
      return {
        certChainPem,
        notAfter: extractLeafNotAfter(certChainPem),
      };
    } finally {
      for (const cleanup of cleanups) {
        await cleanup().catch(() => {});
      }
    }
  }
}
