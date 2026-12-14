import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { toChecksumAddress } from "@tinycloud/sdk-core/held-credentials";
import {
  canonicalize,
  didKeyFromEd25519PublicKey,
  signCompactUcanAuthorization,
  toBase64Url,
} from "@tinycloud/share-envelope";
import type { AcmeIssuer } from "../acme.js";
import { HOLDER_BINDING_DOMAIN, PROFILE_ROWS, canonicalDigest, sha256Base64Url } from "../credentials.js";
import { InMemoryDnsProvider } from "../dns/memory.js";
import { createNonceRequest, createStartRequest } from "../node-proof.js";
import { emailBindingBytes } from "../onboarding-binding.js";
import { TOS_VERSION, tosHash } from "../terms.js";
import { TunnelQuotaLimiter } from "../tunnel/rate-limit.js";
import { TunnelRoom, type TunnelRoomOptions } from "../tunnel/room.js";
import type { Env, RuntimeDeps } from "../types.js";
import { createWorker } from "../worker.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export const HELD_ISSUER = "did:web:issuer.credentials.org";
export const HELD_KID = "did:web:issuer.credentials.org#held-test";
export const DIRECT_ISSUER = "did:web:test-issuer.credentials.org";
export const DIRECT_KID = "did:web:test-issuer.credentials.org#k1";
const ACCOUNT_BINDING_DOMAIN = "tinycloud.credentials/account-binding/v1";

export type TestD1Database = D1Database & { sqlite: DatabaseSync };

export function createD1(): TestD1Database {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(fs.readFileSync(path.join(ROOT, "migrations/0001_link_auth.sql"), "utf8"));
  const exec = (sql: string, args: SQLInputValue[]) =>
    sqlite.prepare(sql).all(...args).map((row) => ({ ...row }));

  const d1 = {
    sqlite,
    prepare(sql: string) {
      let args: SQLInputValue[] = [];
      const stmt = {
        bind(...values: unknown[]) {
          args = values.map((v) => (v === undefined ? null : v)) as SQLInputValue[];
          return stmt;
        },
        async first<T = Record<string, unknown>>(column?: string): Promise<T | null> {
          const row = exec(sql, args)[0] ?? null;
          if (!row) return null;
          return (column ? (row as Record<string, unknown>)[column] : row) as T;
        },
        async all<T = Record<string, unknown>>() {
          return { results: exec(sql, args) as T[], success: true, meta: {} };
        },
        async run() {
          return { results: exec(sql, args), success: true, meta: {} };
        },
        execNow() {
          return { results: exec(sql, args), success: true, meta: {} };
        },
      };
      return stmt;
    },
    async batch(statements: Array<{ execNow(): unknown }>) {
      sqlite.exec("BEGIN");
      try {
        const out = statements.map((s) => s.execNow());
        sqlite.exec("COMMIT");
        return out;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
  };
  return d1 as unknown as TestD1Database;
}

// ---------- In-memory WebSocketPair + DurableObjectState mock for TunnelRoom ----------

type WsListener = (ev: unknown) => void;

export class MockWebSocket {
  readyState = 1; // OPEN
  peer: MockWebSocket | null = null;
  private attachment: unknown = null;
  private readonly listeners = new Map<string, Set<WsListener>>();
  onSend?: (data: string | ArrayBuffer) => boolean;
  onClosed?: (code: number, reason: string) => void;

  accept(): void {}

  serializeAttachment(value: unknown): void {
    this.attachment = value === undefined ? null : JSON.parse(JSON.stringify(value));
  }

  deserializeAttachment(): unknown {
    return this.attachment === null ? null : JSON.parse(JSON.stringify(this.attachment));
  }

  addEventListener(type: string, fn: WsListener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(fn);
  }

  removeEventListener(type: string, fn: WsListener): void {
    this.listeners.get(type)?.delete(fn);
  }

  private emit(type: string, event: unknown): void {
    for (const fn of [...(this.listeners.get(type) ?? [])]) {
      fn(event);
    }
  }

  send(data: string | ArrayBuffer): void {
    if (this.readyState !== 1) throw new Error("WebSocket is not open");
    if (!this.peer || this.peer.readyState !== 1) return;
    const peer = this.peer;
    queueMicrotask(() => {
      if (peer.readyState !== 1) return;
      if (peer.onSend && !peer.onSend(data)) return;
      peer.emit("message", { data });
    });
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState >= 2) return;
    this.readyState = 3;
    const peer = this.peer;
    this.onClosed?.(code, reason);
    this.emit("close", { code, reason, wasClean: true });
    if (peer && peer.readyState < 2) {
      peer.readyState = 3;
      peer.onClosed?.(code, reason);
      peer.emit("close", { code, reason, wasClean: true });
    }
  }
}

export class MockWebSocketPair {
  0: MockWebSocket;
  1: MockWebSocket;

  constructor() {
    const a = new MockWebSocket();
    const b = new MockWebSocket();
    a.peer = b;
    b.peer = a;
    this[0] = a;
    this[1] = b;
  }
}

export class MockAutoResponsePair {
  constructor(
    public readonly request: string,
    public readonly response: string
  ) {}
}

export function installWebSocketGlobals(): void {
  const g = globalThis as Record<string, unknown>;
  if (!g.WebSocketPair) g.WebSocketPair = MockWebSocketPair;
  if (!g.WebSocketRequestResponsePair) g.WebSocketRequestResponsePair = MockAutoResponsePair;
}

class MockDurableObjectState {
  private sockets: Array<{ ws: MockWebSocket; tags: string[] }> = [];
  private autoResp: { request: string; response: string } | null = null;
  private alarmAt: number | null = null;
  private alarmTimer: ReturnType<typeof setTimeout> | null = null;
  private room: TunnelRoom | null = null;

  constructor(private readonly getNow: () => number = () => Date.now()) {}

  readonly storage = {
    setAlarm: async (ts: number | Date) => {
      const target = typeof ts === "number" ? ts : ts.getTime();
      this.alarmAt = target;
      if (this.alarmTimer) clearTimeout(this.alarmTimer);
      const delay = Math.max(0, target - this.getNow());
      this.alarmTimer = setTimeout(() => {
        this.alarmAt = null;
        void this.room?.alarm();
      }, delay);
    },
    getAlarm: async () => this.alarmAt,
    deleteAlarm: async () => {
      this.alarmAt = null;
      if (this.alarmTimer) clearTimeout(this.alarmTimer);
      this.alarmTimer = null;
    },
  };

  attachRoom(room: TunnelRoom): void {
    this.room = room;
  }

  setWebSocketAutoResponse(pair: { request: string; response: string }): void {
    this.autoResp = pair;
  }

  acceptWebSocket(ws: WebSocket, tags: string[] = []): void {
    const mock = ws as unknown as MockWebSocket;
    this.sockets.push({ ws: mock, tags });
    mock.onSend = (data) => {
      if (this.autoResp && typeof data === "string" && data === this.autoResp.request) {
        mock.send(this.autoResp.response);
        return false;
      }
      void this.room?.webSocketMessage(ws, data);
      return true;
    };
    mock.onClosed = (code, reason) => {
      this.sockets = this.sockets.filter((s) => s.ws !== mock);
      void this.room?.webSocketClose(ws, code, reason);
    };
  }

  getWebSockets(tag?: string): WebSocket[] {
    return this.sockets
      .filter((entry) => entry.ws.readyState === 1 && (!tag || entry.tags.includes(tag)))
      .map((entry) => entry.ws as unknown as WebSocket);
  }

  dispose(): void {
    if (this.alarmTimer) clearTimeout(this.alarmTimer);
    this.alarmTimer = null;
    for (const entry of [...this.sockets]) {
      entry.ws.close(1001, "harness closed");
    }
    this.sockets = [];
  }
}

export interface TunnelRoomNamespaceMock {
  namespace: DurableObjectNamespace;
  rooms: Map<string, { room: TunnelRoom; state: MockDurableObjectState }>;
  dispose(): void;
}

export function createTunnelRoomNamespace(
  getEnv: () => Env,
  roomOpts: TunnelRoomOptions = {},
  getNow: () => number = () => Date.now()
): TunnelRoomNamespaceMock {
  installWebSocketGlobals();
  const rooms = new Map<string, { room: TunnelRoom; state: MockDurableObjectState }>();

  const namespace = {
    idFromName(name: string) {
      return { toString: () => name, name } as unknown as DurableObjectId;
    },
    get(id: DurableObjectId) {
      const key = id.toString();
      let entry = rooms.get(key);
      if (!entry) {
        const state = new MockDurableObjectState(getNow);
        const room = new TunnelRoom(
          state as unknown as DurableObjectState,
          getEnv(),
          { quotaLimiter: new TunnelQuotaLimiter(), ...roomOpts }
        );
        state.attachRoom(room);
        entry = { room, state };
        rooms.set(key, entry);
      }
      return {
        fetch: (input: RequestInfo | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          return entry!.room.fetch(req);
        },
      } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace;

  return {
    namespace,
    rooms,
    dispose() {
      for (const entry of rooms.values()) {
        entry.state.dispose();
      }
      rooms.clear();
    },
  };
}

// ---------- Keypairs, Credentials, Onboarding & Invocation Helpers ----------

export interface NodeKeypair {
  secret: Uint8Array;
  publicKey: Uint8Array;
  did: string;
  sign(bytes: Uint8Array): Promise<Uint8Array>;
}

export interface EthSigner {
  address: string;
  accountDid: string;
  signPersonalMessage(message: string): Promise<string>;
}

export function makeEd25519Keypair(): NodeKeypair {
  const secret = ed25519.utils.randomPrivateKey();
  const publicKey = ed25519.getPublicKey(secret);
  return {
    secret,
    publicKey,
    did: didKeyFromEd25519PublicKey(publicKey),
    sign: async (bytes: Uint8Array) => ed25519.sign(bytes, secret),
  };
}

export function makeEthSigner(privKey?: Uint8Array): EthSigner {
  const key = privKey ?? secp256k1.utils.randomPrivateKey();
  const hash = keccak_256(secp256k1.getPublicKey(key, false).slice(1));
  const address = toChecksumAddress("0x" + Buffer.from(hash.slice(12)).toString("hex"));
  return {
    address,
    accountDid: `did:pkh:eip155:1:${address}`,
    async signPersonalMessage(message: string) {
      const msg = new TextEncoder().encode(message);
      const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${msg.length}`);
      const digest = keccak_256(new Uint8Array([...prefix, ...msg]));
      const sig = secp256k1.sign(digest, key, { lowS: true });
      const out = new Uint8Array(65);
      out.set(sig.toCompactRawBytes(), 0);
      out[64] = sig.recovery + 27;
      return "0x" + Buffer.from(out).toString("hex");
    },
  };
}

function b64Json(obj: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

export interface TestHarness {
  env: Env;
  db: TestD1Database;
  dnsProvider: InMemoryDnsProvider;
  issuerKey: NodeKeypair;
  tunnelRooms: TunnelRoomNamespaceMock;
  assets: Map<string, string>;
  worker: ExportedHandler<Env>;
  nowMs: number;
  setNow(ms: number): void;
  close(): void;
}

export function createTestHarness(opts: {
  generatedNamesOnly?: boolean;
  nameReleaseCooldownMs?: number;
  tunnelMaxBodyBytes?: number;
  tunnelRoomOpts?: TunnelRoomOptions;
  acmeIssuer?: AcmeIssuer;
} = {}): TestHarness {
  const db = createD1();
  const dnsProvider = new InMemoryDnsProvider();
  const issuerKey = makeEd25519Keypair();
  const assets = new Map<string, string>();
  let timeOffsetMs = 0;
  const getNow = () => Date.now() + timeOffsetMs;

  const issuer = (issuerDid: string, kid: string, profiles: string[]) => ({
    issuerDid,
    kid,
    alg: "EdDSA",
    publicKey: toBase64Url(issuerKey.publicKey),
    origin: "https://witness.credentials.org",
    vcts: ["opencredentials.email/v1"],
    profiles,
    notBefore: "2020-01-01T00:00:00Z",
    retiredAt: null,
    notAfter: "2100-01-01T00:00:00Z",
  });

  const acmeIssuer: AcmeIssuer = opts.acmeIssuer ?? {
    async issueCertificate({ domain }) {
      return {
        certChainPem: `-----BEGIN CERTIFICATE-----\nMIIBfakeCertFor-${domain}\n-----END CERTIFICATE-----\n`,
        notAfter: new Date(getNow() + 90 * 24 * 60 * 60 * 1000).toISOString(),
      };
    },
  };

  let envRef!: Env;
  const tunnelRooms = createTunnelRoomNamespace(
    () => envRef,
    {
      now: getNow,
      ...opts.tunnelRoomOpts,
    },
    getNow
  );

  envRef = {
    DB: db,
    TUNNEL_ROOMS: tunnelRooms.namespace,
    ASSETS: {
      async fetch(input: RequestInfo | URL) {
        const url = new URL(input instanceof Request ? input.url : String(input));
        const body = assets.get(url.pathname);
        if (body === undefined) return new Response("Not Found", { status: 404 });
        return new Response(body, {
          status: 200,
          headers: { "Content-Type": "application/javascript; charset=utf-8", ETag: `"${body.length}"` },
        });
      },
    } as unknown as Fetcher,
    ADMIN_TOKEN: "admin-token-for-tests-0123456789abcdef",
    API_HOSTNAME: "api.tinycloud.link",
    GENERATED_NAMES_ONLY: opts.generatedNamesOnly ? "true" : undefined,
    NAME_RELEASE_COOLDOWN_MS:
      opts.nameReleaseCooldownMs !== undefined ? String(opts.nameReleaseCooldownMs) : undefined,
    TUNNEL_MAX_BODY_BYTES:
      opts.tunnelMaxBodyBytes !== undefined ? String(opts.tunnelMaxBodyBytes) : undefined,
    EXTRA_TRUSTED_ISSUERS_JSON: JSON.stringify([
      issuer(HELD_ISSUER, HELD_KID, ["tinycloud.email-held/v1"]),
      issuer(DIRECT_ISSUER, DIRECT_KID, ["tinycloud.email-proof/v1"]),
    ]),
  };

  const deps: RuntimeDeps = {
    dnsProvider,
    acmeIssuer,
    now: getNow,
  };
  const worker = createWorker(deps);

  return {
    env: envRef,
    db,
    dnsProvider,
    issuerKey,
    tunnelRooms,
    assets,
    worker,
    get nowMs() {
      return getNow();
    },
    setNow(ms: number) {
      timeOffsetMs = ms - Date.now();
    },
    close() {
      tunnelRooms.dispose();
    },
  };
}

export function mintHeldEmailSdJwt(
  harness: TestHarness,
  { accountDid, email = "alice@example.org" }: { accountDid: string; email?: string }
): string {
  const nowSec = Math.floor(harness.nowMs / 1000);
  const dEmail = b64Json([`salt-${crypto.randomUUID()}`, "email", email]);
  const dDomain = b64Json([`salt-${crypto.randomUUID()}`, "emailDomain", email.split("@")[1]]);
  const header = { alg: "EdDSA", typ: "vc+sd-jwt", kid: HELD_KID };
  const payload = {
    iss: HELD_ISSUER,
    sub: accountDid,
    vct: "opencredentials.email/v1",
    profile: "tinycloud.email-held/v1",
    profileVersion: 1,
    iat: nowSec,
    nbf: nowSec,
    exp: nowSec + 30 * 24 * 60 * 60,
    jti: `urn:uuid:${crypto.randomUUID()}`,
    holderBinding: { did: accountDid, signingDomain: ACCOUNT_BINDING_DOMAIN },
    status: { method: "none" },
    _sd_alg: "sha-256",
    _sd: [sha256Base64Url(dEmail), sha256Base64Url(dDomain)],
  };
  const h = b64Json(header);
  const p = b64Json(payload);
  const sig = ed25519.sign(new TextEncoder().encode(`${h}.${p}`), harness.issuerKey.secret);
  return `${h}.${p}.${toBase64Url(sig)}~${dEmail}~${dDomain}~`;
}

export function mintDirectEmailProof(
  harness: TestHarness,
  {
    bindTo,
    email = "alice@example.org",
    ageSeconds = 0,
    holder = makeEd25519Keypair(),
  }: { bindTo: string; email?: string; ageSeconds?: number; holder?: NodeKeypair }
) {
  const nowSec = Math.floor(harness.nowMs / 1000) - ageSeconds;
  const row = PROFILE_ROWS["tinycloud.email-proof/v1"];
  const domain = email.split("@")[1];
  const dEmail = b64Json([`salt-${crypto.randomUUID()}`, "email", email]);
  const dDomain = b64Json([`salt-${crypto.randomUUID()}`, "emailDomain", domain]);
  const jti = `urn:uuid:${crypto.randomUUID()}`;
  const header = { alg: "EdDSA", typ: "vc+sd-jwt", kid: DIRECT_KID };
  const payload = {
    iss: DIRECT_ISSUER,
    sub: holder.did,
    vct: "opencredentials.email/v1",
    profile: "tinycloud.email-proof/v1",
    profileVersion: 1,
    descriptorDigest: row.descriptorDigest,
    iat: nowSec,
    nbf: nowSec,
    exp: nowSec + 3600,
    jti,
    holderBinding: { did: holder.did, signingDomain: HOLDER_BINDING_DOMAIN },
    status: { method: "none" },
    _sd_alg: "sha-256",
    _sd: [sha256Base64Url(dEmail), sha256Base64Url(dDomain)],
  };
  const h = b64Json(header);
  const p = b64Json(payload);
  const sig = ed25519.sign(new TextEncoder().encode(`${h}.${p}`), harness.issuerKey.secret);
  const iso = (sec: number) => new Date(sec * 1000).toISOString();
  const claims = { email, emailDomain: domain };
  const envelope = {
    type: "OpenCredentialsIssuedCredential",
    version: 1,
    protocol: "tinycloud.credentials/acquisition/v1",
    profile: { id: "tinycloud.email-proof/v1", version: 1 },
    credentialType: { id: "opencredentials.email/v1", version: 1 },
    schema: "opencredentials.email/v1",
    format: "vc+sd-jwt",
    issuerDid: DIRECT_ISSUER,
    issuerKid: DIRECT_KID,
    subjectDid: holder.did,
    holderDid: holder.did,
    claims,
    claimsDigest: canonicalDigest(claims),
    descriptorDigest: row.descriptorDigest,
    credentialId: jti,
    issuedAt: iso(nowSec),
    notBefore: iso(nowSec),
    expiresAt: iso(nowSec + 3600),
    status: { method: "none", freshnessSeconds: 300 },
    credential: `${h}.${p}.${toBase64Url(sig)}~${dEmail}~${dDomain}~`,
  };
  const signature = toBase64Url(
    ed25519.sign(emailBindingBytes({ rootDid: bindTo, credentialId: jti, holderDid: holder.did }), holder.secret)
  );
  return { envelope, signature };
}

export async function callWorker(
  harness: TestHarness,
  method: string,
  url: string,
  {
    body,
    headers = {},
  }: { body?: unknown; headers?: Record<string, string> } = {}
) {
  const full = url.startsWith("http") ? url : `https://api.tinycloud.link${url}`;
  const reqHeaders = new Headers(headers);
  const init: RequestInit = { method, headers: reqHeaders, redirect: "manual" };
  if (body !== undefined) {
    init.body =
      typeof body === "string" || body instanceof Uint8Array
        ? (body as BodyInit)
        : JSON.stringify(body);
    if (!reqHeaders.has("Content-Type")) reqHeaders.set("Content-Type", "application/json");
  }
  const res = await harness.worker.fetch!(
    new Request(full, init) as unknown as Parameters<NonNullable<typeof harness.worker.fetch>>[0],
    harness.env,
    {} as ExecutionContext
  );
  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

export async function requestNonce(
  harness: TestHarness,
  node: NodeKeypair,
  { nonceRequest, body }: { nonceRequest?: string; body?: unknown } = {}
) {
  const token = nonceRequest ?? (await createNonceRequest(node, { nowMs: harness.nowMs }));
  return callWorker(harness, "POST", "/api/v1/nonce", {
    body: body ?? { node: node.did },
    headers: { Authorization: `Bearer ${token}` },
  });
}

export async function onboard(
  harness: TestHarness,
  {
    eth = makeEthSigner(),
    node = makeEd25519Keypair(),
    email,
    withEmail = true,
    days,
    startRequest,
  }: {
    eth?: EthSigner;
    node?: NodeKeypair;
    email?: string;
    withEmail?: boolean;
    days?: number;
    startRequest?: string;
  } = {}
) {
  const reqToken = startRequest ?? (await createStartRequest(node, { nowMs: harness.nowMs }));
  const prep = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
    body: {
      rootDid: eth.accountDid,
      nodeDid: node.did,
      startRequest: reqToken,
      tosAccepted: true,
      tosVersion: TOS_VERSION,
      tosHash: await tosHash(),
      ...(withEmail ? { sdJwt: mintHeldEmailSdJwt(harness, { accountDid: eth.accountDid, email }) } : {}),
      ...(days !== undefined ? { days } : {}),
    },
  });
  assert.equal(prep.status, 200, prep.text);

  const done = await callWorker(harness, "POST", "/api/v1/onboarding/complete", {
    body: {
      id: prep.json!.id,
      signature: await eth.signPersonalMessage(prep.json!.message as string),
    },
  });
  assert.equal(done.status, 200, done.text);

  const delegation = await callWorker(
    harness,
    "GET",
    `/api/v1/nodes/${encodeURIComponent(node.did)}/delegation`
  );
  assert.equal(delegation.status, 200, delegation.text);
  return { eth, node, prep: prep.json!, done: done.json!, delegation: delegation.json! };
}

export type OnboardedActor = Awaited<ReturnType<typeof onboard>>;

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return Buffer.from(await crypto.subtle.digest("SHA-256", copy)).toString("hex");
}

export async function signInvocation(
  harness: TestHarness,
  who: OnboardedActor,
  method: string,
  pathname: string,
  body: unknown,
  resourcePath: string,
  ability: string,
  opts: {
    nonce?: string;
    audience?: string;
    attenuation?: Record<string, Record<string, Array<Record<string, unknown>>>>;
    proofs?: string[];
    nbf?: number;
    exp?: number;
    factPath?: string;
    bodySha256?: string;
    foreignSigner?: NodeKeypair;
    resignPayload?: Record<string, unknown>;
    tamperPayload?: unknown;
  } = {}
) {
  const bodyText = body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body);
  const bodyBytes = new TextEncoder().encode(bodyText);
  let nonce = opts.nonce;
  if (!nonce) {
    const n = await requestNonce(harness, who.node);
    assert.equal(n.status, 200, n.text);
    nonce = n.json!.nonce as string;
  }
  const now = Math.floor(harness.nowMs / 1000);
  const nbf = opts.nbf ?? now;
  const signed = await signCompactUcanAuthorization({
    issuerDid: who.node.did,
    audienceDid: opts.audience ?? "did:web:tinycloud.link",
    attenuation:
      opts.attenuation ??
      ({ [`tinycloud:link:${who.delegation.rootDid as string}/${resourcePath}`]: { [ability]: [{}] } } as Record<
        string,
        Record<string, Array<Record<string, unknown>>>
      >),
    facts: [
      {
        type: "tinycloud.link.invocation/v1",
        method,
        path: opts.factPath ?? pathname,
        bodySha256: opts.bodySha256 ?? (await sha256Hex(bodyBytes)),
      },
    ],
    proofs: opts.proofs ?? [who.delegation.cid as string],
    notBefore: nbf,
    expiresAt: opts.exp ?? nbf + 60,
    nonce,
    sign: who.node.sign,
  });

  let authorization = signed.authorization;
  if (opts.foreignSigner) {
    const [h, p] = authorization.split(".");
    authorization = `${h}.${p}.${toBase64Url(ed25519.sign(new TextEncoder().encode(`${h}.${p}`), opts.foreignSigner.secret))}`;
  }
  if (opts.resignPayload) {
    const [h, p] = authorization.split(".");
    const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>;
    Object.assign(payload, opts.resignPayload);
    const p2 = toBase64Url(new TextEncoder().encode(canonicalize(payload)));
    authorization = `${h}.${p2}.${toBase64Url(ed25519.sign(new TextEncoder().encode(`${h}.${p2}`), who.node.secret))}`;
  }
  if (opts.tamperPayload) {
    const [h, p, s] = authorization.split(".");
    const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>;
    payload.att = opts.tamperPayload;
    authorization = `${h}.${toBase64Url(new TextEncoder().encode(canonicalize(payload)))}.${s}`;
  }

  return { authorization, nonce, bodyText };
}

export async function invoke(
  harness: TestHarness,
  who: OnboardedActor,
  method: string,
  pathname: string,
  body: unknown,
  resourcePath: string,
  ability: string,
  opts: Parameters<typeof signInvocation>[7] = {}
) {
  const { authorization, nonce, bodyText } = await signInvocation(
    harness,
    who,
    method,
    pathname,
    body,
    resourcePath,
    ability,
    opts
  );
  const res = await callWorker(harness, method, pathname, {
    body: bodyText === "" ? undefined : bodyText,
    headers: { Authorization: `Bearer ${authorization}` },
  });
  return { ...res, authorization, nonce, bodyText };
}
