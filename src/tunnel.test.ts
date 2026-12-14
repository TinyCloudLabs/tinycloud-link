import assert from "node:assert/strict";
import test from "node:test";
import { BODY_CHUNK_BYTES, MAX_FRAME_PAYLOAD_BYTES, encodeFrame, parseFrame } from "./tunnel/protocol.js";
import { TunnelQuotaLimiter } from "./tunnel/rate-limit.js";
import {
  CLOSE_AUTH_TIMEOUT,
  CLOSE_BAD_FRAME,
  CLOSE_FORBIDDEN,
  CLOSE_INVALID_AUTH,
  CLOSE_NAME_NOT_CLAIMED,
  CLOSE_SUPERSEDED,
  CLOSE_TOO_LARGE,
} from "./tunnel/room.js";
import { isPermittedTunnelPath } from "./tunnel/route-policy.js";
import {
  type MockWebSocket,
  type OnboardedActor,
  type TestHarness,
  callWorker,
  createTestHarness,
  invoke,
  makeEd25519Keypair,
  onboard,
  signInvocation,
} from "./test-support/worker-harness.js";

async function openTunnelSocket(harness: TestHarness, name: string): Promise<MockWebSocket> {
  const res = (await harness.worker.fetch!(
    new Request(`https://api.tinycloud.link/v1/tunnel/${name}`, {
      method: "GET",
      headers: { Upgrade: "websocket" },
    }) as unknown as Parameters<NonNullable<typeof harness.worker.fetch>>[0],
    harness.env,
    {} as ExecutionContext
  )) as Response & { webSocket?: MockWebSocket };
  assert.equal(res.status, 101);
  assert.ok(res.webSocket);
  return res.webSocket;
}

function waitForClose(ws: MockWebSocket): Promise<{ code: number; reason: string }> {
  if (ws.readyState === 3) {
    return Promise.resolve({ code: 1000, reason: "" });
  }
  return new Promise((resolve) => {
    ws.addEventListener("close", (ev) => {
      const e = ev as { code: number; reason: string };
      resolve({ code: e.code, reason: e.reason });
    });
  });
}

function waitForMessage(ws: MockWebSocket): Promise<string> {
  return new Promise((resolve, reject) => {
    ws.addEventListener("message", (ev) => {
      resolve(String((ev as { data: unknown }).data));
    });
    ws.addEventListener("close", (ev) => {
      const e = ev as { code: number; reason: string };
      reject(new Error(`closed before message: ${e.code} ${e.reason}`));
    });
  });
}

async function authTunnelSocket(
  harness: TestHarness,
  ws: MockWebSocket,
  who: OnboardedActor,
  name: string,
  opts: Parameters<typeof signInvocation>[7] = {}
) {
  const { authorization } = await signInvocation(
    harness,
    who,
    "CONNECT",
    `/v1/tunnel/${name}`,
    undefined,
    `names/${name}`,
    "tinycloud.link/tunnel",
    opts
  );
  ws.send(JSON.stringify({ type: "auth", authorization }));
}

function attachEchoNode(ws: MockWebSocket): void {
  ws.addEventListener("message", (ev) => {
    const raw = String((ev as { data: unknown }).data);
    let frame;
    try {
      frame = parseFrame(raw);
    } catch {
      return;
    }
    if (frame.type !== "requestBody" || !frame.done) return;
    ws.send(
      encodeFrame({
        type: "response",
        id: frame.id,
        status: 200,
        headers: [["content-type", "text/plain"]],
      })
    );
    ws.send(encodeFrame({ type: "responseBody", id: frame.id, chunk: frame.chunk, done: true }));
  });
}

test("route allow-list accepts TinyCloud protocol routes and rejects disallowed or non-canonical paths", () => {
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
    "/session/retire",
    "/signed/kv",
    "/hooks/tickets",
    "/public/space-1/kv/hello%20world",
    "/encryption/networks",
    "/policy/v3/challenges",
    "/peer/generate/default",
  ];
  for (const p of permitted) {
    assert.equal(isPermittedTunnelPath(p), true, `expected permitted: ${p}`);
  }

  const denied = [
    "/",
    "/admin",
    "/admin/stats",
    "/metrics",
    "/v1/names/mynode",
    "/health",
    "/public/../admin/stats",
    "/public/%2e%2e/admin/stats",
    "/public/%252e%252e/admin/stats",
    "/public\\admin",
    "/%61dmin/stats",
    "/invoke%00",
    "/public/https://evil.invalid",
    "",
  ];
  for (const p of denied) {
    assert.equal(isPermittedTunnelPath(p), false, `expected denied: ${p}`);
  }
});

test("TunnelRoom auth times out unauthenticated sockets with 4408", async () => {
  const harness = createTestHarness({ tunnelRoomOpts: { authTimeoutMs: 40 } });
  try {
    const timeoutWs = await openTunnelSocket(harness, "timeoutnode");
    const timedOut = await waitForClose(timeoutWs);
    assert.equal(timedOut.code, CLOSE_AUTH_TIMEOUT);
  } finally {
    harness.close();
  }
});

test("TunnelRoom auth validates UCAN and name ownership with exact close codes", async () => {
  const harness = createTestHarness();
  try {
    const owner = await onboard(harness);
    const other = await onboard(harness);

    // Malformed / binary auth frame -> 4400
    const badFrameWs = await openTunnelSocket(harness, "badframe");
    const badFrameClosed = waitForClose(badFrameWs);
    badFrameWs.send(JSON.stringify({ type: "nope" }));
    assert.equal((await badFrameClosed).code, CLOSE_BAD_FRAME);

    const binWs = await openTunnelSocket(harness, "binframe");
    const binClosed = waitForClose(binWs);
    binWs.send(new ArrayBuffer(4));
    assert.equal((await binClosed).code, CLOSE_BAD_FRAME);

    // Unclaimed name with valid UCAN -> 4404
    const ghostWs = await openTunnelSocket(harness, "ghost");
    const ghostClosed = waitForClose(ghostWs);
    await authTunnelSocket(harness, ghostWs, owner, "ghost");
    assert.equal((await ghostClosed).code, CLOSE_NAME_NOT_CLAIMED);

    // Claim a name as owner
    assert.equal(
      (
        await invoke(
          harness,
          owner,
          "PUT",
          "/v1/names/notyours",
          { lanIps: ["192.168.1.50"] },
          "names/notyours",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );

    // Different owner -> 4403
    const otherWs = await openTunnelSocket(harness, "notyours");
    const otherClosed = waitForClose(otherWs);
    await authTunnelSocket(harness, otherWs, other, "notyours");
    assert.equal((await otherClosed).code, CLOSE_FORBIDDEN);

    // Invalid UCAN signature -> 4401
    const forgedWs = await openTunnelSocket(harness, "notyours");
    const forgedClosed = waitForClose(forgedWs);
    await authTunnelSocket(harness, forgedWs, owner, "notyours", { foreignSigner: makeEd25519Keypair() });
    assert.equal((await forgedClosed).code, CLOSE_INVALID_AUTH);

    // Valid UCAN -> ack
    const okWs = await openTunnelSocket(harness, "notyours");
    const ackPromise = waitForMessage(okWs);
    await authTunnelSocket(harness, okWs, owner, "notyours");
    assert.deepEqual(JSON.parse(await ackPromise), { type: "ack" });

    // Auto-response ping -> pong
    const pongPromise = waitForMessage(okWs);
    okWs.send("ping");
    assert.equal(await pongPromise, "pong");
  } finally {
    harness.close();
  }
});

test("TunnelRoom proxies HTTP over <name>.tinycloud.link, strips Cookie/Set-Cookie, handles chunking & newest-wins", async () => {
  const harness = createTestHarness();
  try {
    // Even if ASSETS has files at /healthz or /start/openkey.js, <label>.tinycloud.link NEVER falls through to ASSETS
    harness.assets.set("/healthz", "asset-should-never-serve");
    const owner = await onboard(harness);
    assert.equal(
      (
        await invoke(
          harness,
          owner,
          "PUT",
          "/v1/names/mynode",
          { lanIps: ["192.168.1.50"] },
          "names/mynode",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );

    // No active socket -> 502 (never ASSETS!)
    const offlineRes = await callWorker(harness, "GET", "https://mynode.tinycloud.link/healthz");
    assert.equal(offlineRes.status, 502);

    // Deeper multi-label subdomain returns 404
    const deepRes = await callWorker(harness, "GET", "https://a.mynode.tinycloud.link/healthz");
    assert.equal(deepRes.status, 404);

    const first = await openTunnelSocket(harness, "mynode");
    const firstAck = waitForMessage(first);
    await authTunnelSocket(harness, first, owner, "mynode");
    assert.deepEqual(JSON.parse(await firstAck), { type: "ack" });

    // Second connection supersedes the first with 4410
    const firstClosed = waitForClose(first);
    const second = await openTunnelSocket(harness, "mynode");
    const secondAck = waitForMessage(second);
    await authTunnelSocket(harness, second, owner, "mynode");
    assert.deepEqual(JSON.parse(await secondAck), { type: "ack" });
    assert.equal((await firstClosed).code, CLOSE_SUPERSEDED);

    let seenHeaders: Array<[string, string]> = [];
    let requestBodyFrames = 0;
    const bodyChunks: string[] = [];

    second.addEventListener("message", (ev) => {
      const frame = parseFrame(String((ev as { data: unknown }).data));
      if (frame.type === "request") {
        seenHeaders = frame.headers;
        requestBodyFrames = 0;
        bodyChunks.length = 0;
      }
      if (frame.type === "requestBody") {
        requestBodyFrames += 1;
        bodyChunks.push(frame.chunk);
        if (frame.done) {
          const payload = Buffer.concat(bodyChunks.map((c) => Buffer.from(c, "base64")));
          second.send(
            encodeFrame({
              type: "response",
              id: frame.id,
              status: 200,
              headers: [
                ["content-type", "text/plain"],
                ["set-cookie", "secret=1; HttpOnly"],
                ["x-ok", "yes"],
                ["x-multi", "one"],
                ["x-multi", "two"],
              ],
            })
          );
          second.send(
            encodeFrame({
              type: "responseBody",
              id: frame.id,
              chunk: payload.toString("base64"),
              done: true,
            })
          );
        }
      }
    });

    // Disallowed route gets 403 before reaching node
    const disallowed = await callWorker(harness, "GET", "https://mynode.tinycloud.link/admin/stats");
    assert.equal(disallowed.status, 403);

    // Stripped Cookie / Set-Cookie, preserved custom and duplicate headers, chunked body >256 KiB
    const largeBody = "z".repeat(BODY_CHUNK_BYTES + 10_000);
    const ok = await callWorker(harness, "POST", "https://mynode.tinycloud.link/invoke?q=1", {
      body: largeBody,
      headers: {
        cookie: "caller=secret",
        "x-trace": "keep-me",
        "content-type": "text/plain",
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.text, largeBody);
    assert.ok(requestBodyFrames > 1);
    assert.equal(ok.headers.get("set-cookie"), null);
    assert.equal(ok.headers.get("x-ok"), "yes");
    assert.equal(seenHeaders.some(([k]) => k.toLowerCase() === "cookie"), false);
    assert.equal(seenHeaders.some(([k, v]) => k.toLowerCase() === "x-trace" && v === "keep-me"), true);

    // Admin info shows live connected tunnel metadata
    const info = await callWorker(harness, "GET", "/api/admin/name/mynode", {
      headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
    });
    assert.equal(info.status, 200);
    assert.equal((info.json!.tunnel as { connected: boolean }).connected, true);
    assert.equal((info.json!.tunnel as { nodeDid: string }).nodeDid, owner.node.did);

    // Oversized WS frame from node closes with 1009
    const closedTooLarge = waitForClose(second);
    second.send(encodeFrame({ type: "responseBody", id: "x", chunk: "a".repeat(MAX_FRAME_PAYLOAD_BYTES + 64), done: true }));
    assert.equal((await closedTooLarge).code, CLOSE_TOO_LARGE);
  } finally {
    harness.close();
  }
});

test("TunnelRoom enforces body caps (413/502), timeouts (504), quota (429), expiry, and disconnects on revoke/delete/ban", async () => {
  const quotaLimiter = new TunnelQuotaLimiter({ requestsPerHour: 20, bytesPerDay: 100_000 });
  const harness = createTestHarness({
    tunnelMaxBodyBytes: 120,
    tunnelRoomOpts: { quotaLimiter, requestTimeoutMs: 40 },
  });
  try {
    const owner = await onboard(harness);
    assert.equal(
      (
        await invoke(
          harness,
          owner,
          "PUT",
          "/v1/names/limits",
          { lanIps: ["10.0.0.5"] },
          "names/limits",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );

    const ws = await openTunnelSocket(harness, "limits");
    const ackPromise = waitForMessage(ws);
    await authTunnelSocket(harness, ws, owner, "limits");
    assert.deepEqual(JSON.parse(await ackPromise), { type: "ack" });

    // 413 on oversized request body
    const tooBigReq = await callWorker(harness, "POST", "https://limits.tinycloud.link/invoke", {
      body: "a".repeat(150),
      headers: { "content-type": "text/plain" },
    });
    assert.equal(tooBigReq.status, 413);

    // 504 on timeout
    const timedOut = await callWorker(harness, "GET", "https://limits.tinycloud.link/healthz");
    assert.equal(timedOut.status, 504);

    // 502 + error frame on oversized response body
    let sawErrorFrame = false;
    ws.addEventListener("message", (ev) => {
      const frame = parseFrame(String((ev as { data: unknown }).data));
      if (frame.type === "error") {
        sawErrorFrame = true;
        return;
      }
      if (frame.type === "requestBody" && frame.done) {
        ws.send(encodeFrame({ type: "response", id: frame.id, status: 200, headers: [] }));
        ws.send(
          encodeFrame({
            type: "responseBody",
            id: frame.id,
            chunk: Buffer.from("x".repeat(200)).toString("base64"),
            done: true,
          })
        );
      }
    });
    const tooBigRes = await callWorker(harness, "GET", "https://limits.tinycloud.link/healthz");
    assert.equal(tooBigRes.status, 502);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(sawErrorFrame, true);

    // Revoking delegation immediately disconnects live DO tunnel
    const closedOnRevoke = waitForClose(ws);
    const rev = await callWorker(harness, "POST", "/api/admin/revoke", {
      body: { did: owner.node.did },
      headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
    });
    assert.equal(rev.status, 200);
    assert.equal((await closedOnRevoke).code, CLOSE_FORBIDDEN);
    assert.equal((await callWorker(harness, "GET", "https://limits.tinycloud.link/healthz")).status, 502);

    // Re-onboard and test expiration + quota + delete disconnect
    const owner2 = await onboard(harness, { eth: owner.eth, node: owner.node, withEmail: false, days: 1 });
    const ws2 = await openTunnelSocket(harness, "limits");
    const ack2 = waitForMessage(ws2);
    await authTunnelSocket(harness, ws2, owner2, "limits");
    assert.deepEqual(JSON.parse(await ack2), { type: "ack" });
    attachEchoNode(ws2);

    assert.equal((await callWorker(harness, "GET", "https://limits.tinycloud.link/healthz")).status, 200);

    // Deleting name immediately closes live DO tunnel (4404)
    const closedOnDelete = waitForClose(ws2);
    const del = await invoke(
      harness,
      owner2,
      "DELETE",
      "/v1/names/limits",
      undefined,
      "names/limits",
      "tinycloud.link/delete"
    );
    assert.equal(del.status, 200);
    assert.equal((await closedOnDelete).code, CLOSE_NAME_NOT_CLAIMED);

    // Re-claim and verify delegation expiration closes socket on next HTTP request
    assert.equal(
      (
        await invoke(
          harness,
          owner2,
          "PUT",
          "/v1/names/limits",
          { lanIps: ["10.0.0.5"] },
          "names/limits",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );
    const ws3 = await openTunnelSocket(harness, "limits");
    const ack3 = waitForMessage(ws3);
    await authTunnelSocket(harness, ws3, owner2, "limits");
    assert.deepEqual(JSON.parse(await ack3), { type: "ack" });

    // Advance clock past 1-day delegation expiry
    const closedOnExpiry = waitForClose(ws3);
    harness.setNow(harness.nowMs + 2 * 86400 * 1000);
    const afterExpiry = await callWorker(harness, "GET", "https://limits.tinycloud.link/healthz");
    assert.equal(afterExpiry.status, 502);
    assert.equal((await closedOnExpiry).code, CLOSE_FORBIDDEN);

    // Takedown, ban, and self-revocation each disconnect live tunnels immediately
    const owner3 = await onboard(harness, { eth: owner2.eth, node: owner2.node, withEmail: false, days: 30 });
    const ws4 = await openTunnelSocket(harness, "limits");
    const ack4 = waitForMessage(ws4);
    await authTunnelSocket(harness, ws4, owner3, "limits");
    assert.deepEqual(JSON.parse(await ack4), { type: "ack" });
    const closedOnTakedown = waitForClose(ws4);
    assert.equal(
      (
        await callWorker(harness, "POST", "/api/admin/takedown", {
          body: { name: "limits", reason: "policy" },
          headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
        })
      ).status,
      200
    );
    assert.equal((await closedOnTakedown).code, CLOSE_FORBIDDEN);

    assert.equal(
      (
        await callWorker(harness, "POST", "/api/admin/restore", {
          body: { name: "limits" },
          headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
        })
      ).status,
      200
    );
    const ws5 = await openTunnelSocket(harness, "limits");
    const ack5 = waitForMessage(ws5);
    await authTunnelSocket(harness, ws5, owner3, "limits");
    assert.deepEqual(JSON.parse(await ack5), { type: "ack" });
    const closedOnSelfRevoke = waitForClose(ws5);
    assert.equal(
      (
        await invoke(
          harness,
          owner3,
          "DELETE",
          `/api/v1/nodes/${encodeURIComponent(owner3.node.did)}/delegation`,
          undefined,
          `nodes/${owner3.node.did}/delegation`,
          "tinycloud.link/delete"
        )
      ).status,
      200
    );
    assert.equal((await closedOnSelfRevoke).code, CLOSE_FORBIDDEN);

    const owner4 = await onboard(harness, { eth: owner3.eth, node: owner3.node, withEmail: false, days: 30 });
    const ws6 = await openTunnelSocket(harness, "limits");
    const ack6 = waitForMessage(ws6);
    await authTunnelSocket(harness, ws6, owner4, "limits");
    assert.deepEqual(JSON.parse(await ack6), { type: "ack" });
    const closedOnBan = waitForClose(ws6);
    assert.equal(
      (
        await callWorker(harness, "POST", "/api/admin/ban", {
          body: { did: owner4.eth.accountDid },
          headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
        })
      ).status,
      200
    );
    assert.equal((await closedOnBan).code, CLOSE_FORBIDDEN);
  } finally {
    harness.close();
  }
});

test("TunnelQuotaLimiter enforces per-name request/hour and byte/day caps in TunnelRoom", async () => {
  const quotaLimiter = new TunnelQuotaLimiter({ requestsPerHour: 1, bytesPerDay: 1024 });
  const harness = createTestHarness({ tunnelRoomOpts: { quotaLimiter } });
  try {
    const owner = await onboard(harness);
    assert.equal(
      (
        await invoke(
          harness,
          owner,
          "PUT",
          "/v1/names/capped",
          { lanIps: ["10.0.0.5"] },
          "names/capped",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );
    const ws = await openTunnelSocket(harness, "capped");
    const ack = waitForMessage(ws);
    await authTunnelSocket(harness, ws, owner, "capped");
    assert.deepEqual(JSON.parse(await ack), { type: "ack" });
    attachEchoNode(ws);

    assert.equal((await callWorker(harness, "GET", "https://capped.tinycloud.link/healthz")).status, 200);
    const limited = await callWorker(harness, "GET", "https://capped.tinycloud.link/healthz");
    assert.equal(limited.status, 429);
    assert.equal(limited.json!.code, "RELAY_QUOTA_EXCEEDED");
    assert.ok(Number(limited.headers.get("retry-after")) >= 1);
  } finally {
    harness.close();
  }
});
