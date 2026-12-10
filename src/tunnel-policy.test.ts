import assert from "node:assert/strict";
import test from "node:test";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import WebSocket from "ws";
import { DnsO1AcmeIssuer } from "./acme.js";
import { InMemoryDnsProvider } from "./dns/memory.js";
import {
  GENERATED_NAME_PATTERN,
  canonicalClaimPayload,
  canonicalDeletePayload,
  canonicalTunnelAuthPayload,
  generateNameLabel,
  isGeneratedNameLabel,
} from "./names.js";
import { createServer, type ServerConfig } from "./server.js";
import { FakeAcmeClient } from "./test-support/fake-acme-client.js";
import { InMemoryCertRateLimiter, InMemoryNameStore } from "./test-support/memory-stores.js";
import { didKeySigner, type Signer } from "./test-support/signing.js";
import { encodeFrame, parseFrame } from "./tunnel/protocol.js";
import { TunnelQuotaLimiter } from "./tunnel/rate-limit.js";
import { TunnelRegistry } from "./tunnel/registry.js";
import { isPermittedTunnelPath } from "./tunnel/route-policy.js";
import { attachTunnelUpgrade } from "./tunnel/upgrade.js";
import workerDefault, { isPermittedTunnelPath as workerIsPermitted } from "../worker/src/index.js";

function buildPolicyApp(overrides: Partial<ServerConfig> = {}) {
  const nameStore = new InMemoryNameStore();
  const dnsProvider = new InMemoryDnsProvider();
  const rateLimiter = new InMemoryCertRateLimiter();
  const fakeAcmeClient = new FakeAcmeClient();
  const acmeIssuer = new DnsO1AcmeIssuer({
    directoryUrl: "https://fake-acme.test/directory",
    accountKeyPem: "fake-account-key",
    email: "ops@tinycloud.xyz",
    dnsProvider,
    clientFactory: () => fakeAcmeClient,
    checkPropagation: async () => {},
  });
  const registry = new TunnelRegistry();
  const app = createServer({
    nameStore,
    dnsProvider,
    acmeIssuer,
    rateLimiter,
    tunnelRegistry: registry,
    apiHostname: "api.tinycloud.link",
    ...overrides,
  });
  return { app, nameStore, registry };
}

async function claimName(
  app: ReturnType<typeof createServer>,
  name: string,
  signer: Signer,
  sequence: number
): Promise<Response> {
  const unsigned = {
    version: 1 as const,
    action: "claim" as const,
    name,
    subject: signer.subject,
    lanIps: ["192.168.1.50"],
    sequence,
  };
  const signature = await signer.sign(canonicalClaimPayload(unsigned));
  return app.request(`/v1/names/${name}`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...unsigned, signature }),
  });
}

async function deleteName(
  app: ReturnType<typeof createServer>,
  name: string,
  signer: Signer,
  sequence: number
): Promise<Response> {
  const unsigned = {
    version: 1 as const,
    action: "delete" as const,
    name,
    subject: signer.subject,
    sequence,
  };
  const signature = await signer.sign(canonicalDeletePayload(unsigned));
  return app.request(`/v1/names/${name}`, {
    method: "DELETE",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...unsigned, signature }),
  });
}

test("generated name helper matches tc-<12 base32 chars> format", () => {
  const seen = new Set<string>();
  for (let i = 0; i < 20; i += 1) {
    const label = generateNameLabel();
    assert.match(label, GENERATED_NAME_PATTERN);
    assert.equal(isGeneratedNameLabel(label), true);
    seen.add(label);
  }
  assert.equal(seen.size, 20);
  assert.equal(isGeneratedNameLabel("custom-name"), false);
});

test("route allow-list matches TinyCloud protocol routes and rejects admin/metrics/non-canonical paths", () => {
  const permitted = [
    "/healthz",
    "/info",
    "/version",
    "/invoke",
    "/delegate",
    "/revoke",
    "/attestation",
    "/attestation?nonce=abc",
    "/.well-known/tinycloud/node-keys",
    "/.well-known/encryption/network/main",
    "/delegation/status",
    "/delegation/query",
    "/delegation/renewal/state",
    "/session/retire",
    "/signed/kv",
    "/signed/kv/ticket-1",
    "/hooks/tickets",
    "/hooks/events?ticket=t1",
    "/hooks/webhooks",
    "/public/space-1/kv/100%25done",
    "/public/space-1/kv/hello%20world",
    "/encryption/networks",
    "/encryption/networks/net-1/decrypt",
    "/policy/v3/challenges",
    "/peer/generate/default",
  ];
  for (const path of permitted) {
    assert.equal(isPermittedTunnelPath(path), true, `expected permitted: ${path}`);
    assert.equal(workerIsPermitted(path), true, `expected worker permitted: ${path}`);
  }

  const denied = [
    "/",
    "/admin",
    "/admin/stats",
    "/admin/quota",
    "/admin/quota/space-1",
    "/admin/usage",
    "/admin/renewals",
    "/metrics",
    "/metrics/prometheus",
    "/v1/names/mynode",
    "/health",
    "/public/../admin/stats",
    "/public/%2e%2e/admin/stats",
    "/public/%252e%252e/admin/stats",
    "/public/%25252e%25252e/admin/stats",
    "/public/./secret",
    "/public\\admin",
    "/public/%5cadmin",
    "/%61dmin/stats",
    "/%69nvoke",
    "/invoke%00",
    "/invoke\t",
    "/public/https://evil.invalid",
    "http://evil.invalid/invoke",
    "",
  ];
  for (const path of denied) {
    assert.equal(isPermittedTunnelPath(path), false, `expected denied: ${path}`);
    assert.equal(workerIsPermitted(path), false, `expected worker denied: ${path}`);
  }
});

test("relay rejects disallowed routes with 403 and strips Cookie and Set-Cookie headers", async () => {
  const { app, nameStore, registry } = buildPolicyApp();
  const signer = didKeySigner(201);
  assert.equal((await claimName(app, "tc-routechk2345", signer, 1)).status, 201);

  const server = await new Promise<ReturnType<typeof serve>>((resolve) => {
    const s = serve({ fetch: app.fetch, port: 0 }, () => resolve(s));
  });
  attachTunnelUpgrade(server, { registry, nameStore, authTimeoutMs: 1000 });
  const port = (server.address() as AddressInfo).port;
  const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/tunnel/tc-routechk2345`);

  try {
    const ack = new Promise<void>((resolve, reject) => {
      ws.once("message", (data) => {
        const parsed = JSON.parse(data.toString()) as { type?: string };
        if (parsed.type === "ack") resolve();
        else reject(new Error(`unexpected message: ${data.toString()}`));
      });
      ws.once("error", reject);
    });
    const authPayload = {
      version: 1 as const,
      action: "tunnel" as const,
      name: "tc-routechk2345",
      subject: signer.subject,
      sequence: 2,
    };
    const authSig = await signer.sign(canonicalTunnelAuthPayload(authPayload));
    await new Promise<void>((resolve, reject) => {
      ws.once("open", () => {
        ws.send(JSON.stringify({ ...authPayload, signature: authSig }));
        resolve();
      });
      ws.once("error", reject);
    });
    await ack;

    let seenRequestHeaders: Array<[string, string]> | undefined;
    let forwardedAdmin = false;
    ws.on("message", (data) => {
      const frame = parseFrame(data.toString());
      if (frame.type === "request") {
        seenRequestHeaders = frame.headers;
        if (frame.path.startsWith("/admin") || frame.path.startsWith("/metrics")) {
          forwardedAdmin = true;
        }
      }
      if (frame.type === "requestBody" && frame.done) {
        ws.send(
          encodeFrame({
            type: "response",
            id: frame.id,
            status: 200,
            headers: [
              ["content-type", "application/json"],
              ["set-cookie", "session=secret; HttpOnly"],
              ["x-ok", "yes"],
            ],
          })
        );
        ws.send(
          encodeFrame({
            type: "responseBody",
            id: frame.id,
            chunk: Buffer.from('{"ok":true}').toString("base64"),
            done: true,
          })
        );
      }
    });

    for (const blocked of ["/admin/stats", "/admin/quota", "/metrics", "/public/%2e%2e/admin/stats"]) {
      const deniedRes = await app.request(blocked, {
        headers: { host: "tc-routechk2345.tinycloud.link" },
      });
      assert.equal(deniedRes.status, 403, `expected 403 for ${blocked}`);
    }
    assert.equal(forwardedAdmin, false);

    const okRes = await app.request("/healthz", {
      headers: {
        host: "tc-routechk2345.tinycloud.link",
        cookie: "session=caller-secret",
        "x-trace": "keep-me",
      },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("set-cookie"), null);
    assert.equal(okRes.headers.get("x-ok"), "yes");
    assert.ok(seenRequestHeaders);
    assert.equal(
      seenRequestHeaders.some(([k]) => k.toLowerCase() === "cookie"),
      false
    );
    assert.equal(
      seenRequestHeaders.some(([k, v]) => k.toLowerCase() === "x-trace" && v === "keep-me"),
      true
    );
  } finally {
    ws.terminate();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("TunnelQuotaLimiter enforces per-name request/hour and byte/day caps and rolling expiry", async () => {
  const limiter = new TunnelQuotaLimiter({ requestsPerHour: 2, bytesPerDay: 25 });
  const t0 = 1_700_000_000_000;

  assert.deepEqual(limiter.checkAndConsumeRequest("tc-quota234567", 5, t0), { allowed: true });
  assert.deepEqual(limiter.checkAndConsumeRequest("tc-quota234567", 5, t0 + 1000), { allowed: true });
  const reqLimited = limiter.checkAndConsumeRequest("tc-quota234567", 5, t0 + 2000);
  assert.equal(reqLimited.allowed, false);
  if (!reqLimited.allowed) {
    assert.equal(reqLimited.reason, "requests");
    assert.ok(reqLimited.retryAfterSeconds >= 1);
  }

  // After rolling 1h request window expires, requests are allowed again, until 24h byte cap hits.
  const tAfterHour = t0 + 61 * 60 * 1000;
  assert.deepEqual(limiter.checkAndConsumeRequest("tc-quota234567", 10, tAfterHour), { allowed: true });
  const byteLimited = limiter.recordResponseBytes("tc-quota234567", 20, tAfterHour);
  assert.equal(byteLimited.allowed, false);
  if (!byteLimited.allowed) {
    assert.equal(byteLimited.reason, "bytes");
  }

  // Separate name has its own independent quota.
  assert.deepEqual(limiter.checkAndConsumeRequest("tc-othername23", 10, tAfterHour), { allowed: true });
});

test("relay returns 429 with RELAY_QUOTA_EXCEEDED and Retry-After when per-name quota is exhausted", async () => {
  const quotaLimiter = new TunnelQuotaLimiter({ requestsPerHour: 1, bytesPerDay: 1024 });
  const { app, nameStore, registry } = buildPolicyApp({ tunnelQuotaLimiter: quotaLimiter });
  const signer = didKeySigner(202);
  assert.equal((await claimName(app, "tc-capped23456", signer, 1)).status, 201);

  const server = await new Promise<ReturnType<typeof serve>>((resolve) => {
    const s = serve({ fetch: app.fetch, port: 0 }, () => resolve(s));
  });
  attachTunnelUpgrade(server, { registry, nameStore, authTimeoutMs: 1000 });
  const port = (server.address() as AddressInfo).port;
  const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/tunnel/tc-capped23456`);

  try {
    const ack = new Promise<void>((resolve, reject) => {
      ws.once("message", (data) => {
        const parsed = JSON.parse(data.toString()) as { type?: string };
        if (parsed.type === "ack") resolve();
        else reject(new Error(`unexpected message: ${data.toString()}`));
      });
      ws.once("error", reject);
    });
    const authPayload = {
      version: 1 as const,
      action: "tunnel" as const,
      name: "tc-capped23456",
      subject: signer.subject,
      sequence: 2,
    };
    const authSig = await signer.sign(canonicalTunnelAuthPayload(authPayload));
    await new Promise<void>((resolve, reject) => {
      ws.once("open", () => {
        ws.send(JSON.stringify({ ...authPayload, signature: authSig }));
        resolve();
      });
      ws.once("error", reject);
    });
    await ack;

    ws.on("message", (data) => {
      const frame = parseFrame(data.toString());
      if (frame.type === "requestBody" && frame.done) {
        ws.send(encodeFrame({ type: "response", id: frame.id, status: 200, headers: [] }));
        ws.send(encodeFrame({ type: "responseBody", id: frame.id, chunk: "", done: true }));
      }
    });

    const first = await app.request("/healthz", { headers: { host: "tc-capped23456.tinycloud.link" } });
    assert.equal(first.status, 200);

    const second = await app.request("/healthz", { headers: { host: "tc-capped23456.tinycloud.link" } });
    assert.equal(second.status, 429);
    assert.ok(Number(second.headers.get("retry-after")) >= 1);
    const body = (await second.json()) as { code?: string };
    assert.equal(body.code, "RELAY_QUOTA_EXCEEDED");
  } finally {
    ws.terminate();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("generatedNamesOnly requires tc-<12 base32 chars> for new claims", async () => {
  const { app } = buildPolicyApp({ generatedNamesOnly: true });
  const signer = didKeySigner(203);

  const customRes = await claimName(app, "my-custom-node", signer, 1);
  assert.equal(customRes.status, 400);

  const generated = generateNameLabel();
  const okRes = await claimName(app, generated, signer, 1);
  assert.equal(okRes.status, 201);
});

test("release cooldown reserves a deleted name for its prior subject until cooldown expires", async () => {
  const { app, nameStore } = buildPolicyApp({ nameReleaseCooldownMs: 60_000 });
  const owner = didKeySigner(204);
  const other = didKeySigner(205);
  const name = generateNameLabel();

  assert.equal((await claimName(app, name, owner, 1)).status, 201);
  assert.equal((await deleteName(app, name, owner, 2)).status, 200);

  // Another subject cannot claim during cooldown.
  const otherClaim = await claimName(app, name, other, 1);
  assert.equal(otherClaim.status, 409);
  const cooldownBody = (await otherClaim.json()) as { error?: string; cooldownUntil?: string };
  assert.match(cooldownBody.error ?? "", /cooldown/);
  assert.ok(cooldownBody.cooldownUntil);

  // Prior subject CAN reclaim immediately.
  assert.equal((await claimName(app, name, owner, 3)).status, 201);

  // Delete again and simulate cooldown expiration; another subject can then claim.
  assert.equal((await deleteName(app, name, owner, 4)).status, 200);
  await nameStore.recordCooldown({
    name,
    previousSubject: owner.subject,
    releasedAt: new Date(Date.now() - 120_000).toISOString(),
    cooldownUntil: new Date(Date.now() - 1_000).toISOString(),
  });
  assert.equal((await claimName(app, name, other, 1)).status, 201);
});

test("Cloudflare Worker front blocks disallowed paths, strips cookies, and forwards trusted headers", async () => {
  const originalFetch = globalThis.fetch;
  let capturedUrl = "";
  let capturedHeaders: Headers | null = null;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    capturedUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    capturedHeaders = new Headers(init?.headers);
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "set-cookie": "session=abc; Path=/",
        "x-node": "alive",
      },
    });
  }) as typeof fetch;

  try {
    const blockedReq = new Request("https://tc-worker23456.tinycloud.link/admin/stats");
    const blockedResp = await workerDefault.fetch(blockedReq, { FRONT_SECRET: "front-sec" });
    assert.equal(blockedResp.status, 403);
    assert.equal(capturedUrl, "");

    const allowedReq = new Request("https://tc-worker23456.tinycloud.link/invoke?q=1", {
      method: "POST",
      headers: {
        cookie: "session=should-not-forward",
        "x-custom": "val",
      },
      body: "hello",
    });
    const allowedResp = await workerDefault.fetch(allowedReq, { FRONT_SECRET: "front-sec" });
    assert.equal(allowedResp.status, 200);
    assert.equal(capturedUrl, "https://api.tinycloud.link/invoke?q=1");
    assert.ok(capturedHeaders);
    assert.equal(capturedHeaders.get("x-forwarded-host"), "tc-worker23456.tinycloud.link");
    assert.equal(capturedHeaders.get("x-front-secret"), "front-sec");
    assert.equal(capturedHeaders.get("cookie"), null);
    assert.equal(capturedHeaders.get("x-custom"), "val");
    assert.equal(allowedResp.headers.get("set-cookie"), null);
    assert.equal(allowedResp.headers.get("x-node"), "alive");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
