import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { parseSignedSiweCacao } from "@tinycloud/sdk-core";
import {
  didKeyFromEd25519PublicKey,
  signCompactUcanAuthorization,
  toBase64Url,
} from "@tinycloud/share-envelope";
import { fqdnForName, generateNameLabel } from "./names.js";
import { nodeCode } from "./node-code.js";
import {
  NONCE_REQUEST_TYPE,
  START_REQUEST_TYPE,
  checkNodeProof,
  createNodeProof,
  createNonceRequest,
  createStartRequest,
} from "./node-proof.js";
import { EMAIL_BINDING_DOMAIN, emailBindingBytes } from "./onboarding-binding.js";
import {
  DEFAULT_DELEGATION_DAYS,
  MAX_DELEGATION_DAYS,
  ROOT_ABILITIES,
  clampDelegationDays,
  composeRootDelegation,
  ownerResourcePrefix,
} from "./root-delegation.js";
import { schemaMigrationSql } from "./schema.js";
import { START_CLIENT_JS } from "./start-bundle.js";
import { TOS_VERSION, tosHash, tosResourceUri } from "./terms.js";
import { createTestCsr, createTestEcCsr } from "./test-support/csr.js";
import {
  callWorker,
  createTestHarness,
  invoke,
  makeEd25519Keypair,
  makeEthSigner,
  mintDirectEmailProof,
  mintHeldEmailSdJwt,
  onboard,
  requestNonce,
} from "./test-support/worker-harness.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const sha256Hex = (value: string) => crypto.createHash("sha256").update(value, "utf8").digest("hex");

test("D1 migration matches src/schema.ts byte-for-byte and applies idempotently", () => {
  const fileSql = fs.readFileSync(path.join(ROOT, "migrations/0001_link_auth.sql"), "utf8");
  assert.equal(fileSql, schemaMigrationSql());

  const harness = createTestHarness();
  try {
    harness.db.sqlite.exec(fileSql);
    harness.db.sqlite.exec(fileSql);
    const tables = (
      harness.db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as Array<{
        name: string;
      }>
    ).map((r) => r.name);

    for (const expected of [
      "accounts",
      "account_emails",
      "account_plans",
      "tos_acceptances",
      "node_delegations",
      "start_requests",
      "onboarding_requests",
      "nonce_requests",
      "api_nonces",
      "banned_emails",
      "banned_dids",
      "ban_cascades",
      "link_names",
      "released_names",
      "name_takedowns",
      "rate_events",
      "acme_accounts",
    ]) {
      assert.ok(tables.includes(expected), `missing table ${expected}`);
    }
  } finally {
    harness.close();
  }
});

test("Worker runtime source files contain zero Node built-in or legacy server imports", () => {
  const srcDir = path.join(ROOT, "src");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "test-support") continue;
        walk(full);
      } else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
        files.push(full);
      }
    }
  };
  walk(srcDir);

  const forbidden = [
    /from\s+["']node:/,
    /from\s+["']pg["']/,
    /from\s+["']node-forge["']/,
    /from\s+["']acme-client["']/,
    /from\s+["']@hono\/node-server["']/,
    /from\s+["']ws["']/,
  ];

  for (const file of files) {
    const content = fs.readFileSync(file, "utf8");
    for (const pattern of forbidden) {
      assert.equal(pattern.test(content), false, `${path.relative(ROOT, file)} matched ${pattern}`);
    }
  }
});

test("fixed-seed wire vectors match TinyCloud cross-repo contract", async () => {
  const fixedNodePriv = new Uint8Array(32).fill(0x11);
  const fixedNodePub = ed25519.getPublicKey(fixedNodePriv);
  const fixedNodeDid = didKeyFromEd25519PublicKey(fixedNodePub);
  const fixedRootPriv = new Uint8Array(32).fill(0x22);
  const eth = makeEthSigner(fixedRootPriv);

  const expectedNodeMultibase = "z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";
  assert.equal(fixedNodeDid, `did:key:${expectedNodeMultibase}`);
  assert.match(fixedNodeDid, /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/);
  assert.equal(nodeCode(fixedNodeDid), "4GQF-8z1x-B22S");
  assert.equal(eth.accountDid, "did:pkh:eip155:1:0x1563915e194D8CfBA1943570603F7606A3115508");
  assert.equal(nodeCode(fixedNodeDid).length, 14);
  assert.match(nodeCode(fixedNodeDid), /^[1-9A-HJ-NP-Za-km-z]{4}-[1-9A-HJ-NP-Za-km-z]{4}-[1-9A-HJ-NP-Za-km-z]{4}$/);

  const fixedNowMs = 1797019200_000; // 2026-12-11T20:00:00Z
  const nodeSigner = {
    did: fixedNodeDid,
    sign: async (bytes: Uint8Array) => ed25519.sign(bytes, fixedNodePriv),
  };

  const startReq = await createStartRequest(nodeSigner, {
    nowMs: fixedNowMs,
    jti: "fixedStartJti_0123456789",
  });
  assert.equal(sha256Hex(startReq), "c5fa19eaf2e4ecee120edf6b68794d23353b1e83a930610176a7b44d4d1fc8c2");
  const startCheck = checkNodeProof(startReq, {
    type: START_REQUEST_TYPE,
    maxLifetimeSeconds: 900,
    verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
    nowMs: fixedNowMs,
  });
  assert.equal(startCheck.ok, true);

  const nonceReq = await createNonceRequest(nodeSigner, {
    nowMs: fixedNowMs,
    jti: "fixedNonceJti_0123456789",
  });
  assert.equal(sha256Hex(nonceReq), "22bd635534069192669d3b93a830f10233fa92c3439fb989cc552f0f865e5b5c");
  const nonceCheck = checkNodeProof(nonceReq, {
    type: NONCE_REQUEST_TYPE,
    maxLifetimeSeconds: 60,
    verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
    nowMs: fixedNowMs,
  });
  assert.equal(nonceCheck.ok, true);

  const hash = await tosHash();
  const composed = composeRootDelegation({
    rootDid: eth.accountDid,
    nodeDid: fixedNodeDid,
    nonce: "0123456789abcdef0123456789abcdef",
    issuedAtMs: fixedNowMs,
    expiresAtMs: fixedNowMs + DEFAULT_DELEGATION_DAYS * 86400 * 1000,
    tosVersion: TOS_VERSION,
    tosUri: tosResourceUri(hash),
  });
  assert.ok(
    composed.message.includes(
      `Accept the tinycloud.link Terms of Service (version ${TOS_VERSION}) and let my node (node code ${nodeCode(fixedNodeDid)}) manage my tinycloud.link domain and tunnel for me. `
    )
  );
  assert.ok(composed.message.includes(`URI: ${fixedNodeDid}`));
  assert.deepEqual([...ROOT_ABILITIES], [
    "tinycloud.link/cert",
    "tinycloud.link/claim",
    "tinycloud.link/delete",
    "tinycloud.link/tunnel",
  ]);
  assert.equal(ownerResourcePrefix(eth.accountDid), `tinycloud:link:${eth.accountDid}/`);

  const binding = emailBindingBytes({
    rootDid: eth.accountDid,
    credentialId: "urn:uuid:00000000-0000-0000-0000-000000000001",
    holderDid: fixedNodeDid,
  });
  const bindingText = new TextDecoder().decode(binding);
  assert.ok(bindingText.startsWith(`${EMAIL_BINDING_DOMAIN}\0`));

  const ucan = await signCompactUcanAuthorization({
    issuerDid: fixedNodeDid,
    audienceDid: "did:web:tinycloud.link",
    attenuation: { [`tinycloud:link:${eth.accountDid}/names/mynode`]: { "tinycloud.link/claim": [{}] } },
    facts: [
      {
        type: "tinycloud.link.invocation/v1",
        method: "PUT",
        path: "/v1/names/mynode",
        bodySha256: EMPTY_SHA256,
      },
    ],
    proofs: ["bafkreifixedproofplaceholder"],
    notBefore: Math.floor(fixedNowMs / 1000),
    expiresAt: Math.floor(fixedNowMs / 1000) + 60,
    nonce: "fixed-nonce-0001",
    sign: nodeSigner.sign,
  });
  assert.equal(ucan.authorization.split(".").length, 3);
  assert.equal(
    sha256Hex(ucan.authorization),
    "dc009f80630a71e34d615f0083a2e88e1045c23b74fe158137e411350e5581ba"
  );
});

test("onboarding records ToS acceptance, binds email, and produces a valid sdk-core SIWE CACAO", async () => {
  const harness = createTestHarness();
  try {
    const eth = makeEthSigner();
    const node = makeEd25519Keypair();

    const pending = await callWorker(
      harness,
      "GET",
      `/api/v1/nodes/${encodeURIComponent(node.did)}/delegation`
    );
    assert.equal(pending.status, 404);
    assert.equal(pending.json!.error, "delegation_pending");
    assert.equal(
      pending.json!.startUrl,
      `https://tinycloud.link/start?node=${encodeURIComponent(node.did)}`
    );

    const noNonce = await requestNonce(harness, node);
    assert.equal(noNonce.status, 403);
    assert.equal(noNonce.json!.error, "delegation_required");

    // Terms validation
    const notAccepted = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: false,
        tosVersion: TOS_VERSION,
      },
    });
    assert.equal(notAccepted.status, 400);
    assert.equal(notAccepted.json!.error, "tos_not_accepted");

    const oldTerms = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        tosHash: "0".repeat(64),
      },
    });
    assert.equal(oldTerms.status, 409);
    assert.equal(oldTerms.json!.error, "tos_changed");

    // First-time account without email completes prepare cleanly, then returns email_required at complete
    const noEmailPrep = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        tosHash: await tosHash(),
      },
    });
    assert.equal(noEmailPrep.status, 200, noEmailPrep.text);
    const noEmailDone = await callWorker(harness, "POST", "/api/v1/onboarding/complete", {
      body: {
        id: noEmailPrep.json!.id,
        signature: await eth.signPersonalMessage(noEmailPrep.json!.message as string),
      },
    });
    assert.equal(noEmailDone.status, 409);
    assert.equal(noEmailDone.json!.error, "email_required");

    // Wrong account email credential is refused
    const other = makeEthSigner();
    const wrongDid = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        sdJwt: mintHeldEmailSdJwt(harness, { accountDid: other.accountDid }),
      },
    });
    assert.equal(wrongDid.status, 403);
    assert.equal(wrongDid.json!.error, "email_credential_wrong_account");

    // Full onboarding succeeds and parses cleanly with sdk-core parseSignedSiweCacao
    const { done, delegation } = await onboard(harness, { eth, node, email: "alice@example.org" });
    assert.equal(done.rootDid, eth.accountDid);

    const parsed = await parseSignedSiweCacao(delegation.cacao as string, delegation.cid as string);
    assert.equal(parsed.issuer, eth.accountDid);
    assert.equal(parsed.audience, node.did);
    const resource = `tinycloud:link:${eth.accountDid}/*`;
    assert.deepEqual(Object.keys(parsed.attenuation), [resource]);
    assert.deepEqual(Object.keys(parsed.attenuation[resource]).sort(), [...ROOT_ABILITIES]);
    const lifetimeDays =
      (Date.parse(delegation.expiresAt as string) - Date.parse(delegation.issuedAt as string)) / 86400000;
    assert.equal(lifetimeDays, 365);

    // Delegation GET by CID returns revocation status
    const byCid = await callWorker(harness, "GET", `/api/v1/delegations/${delegation.cid}`);
    assert.equal(byCid.status, 200);
    assert.equal(byCid.json!.revokedAt, null);

    // Returning account adds a second node without proving email again, supporting multi-year days
    const node2 = makeEd25519Keypair();
    const again = await onboard(harness, { eth, node: node2, withEmail: false, days: 999 });
    assert.equal(again.prep.email, null);
    assert.equal(
      (Date.parse(again.delegation.expiresAt as string) - Date.parse(again.delegation.issuedAt as string)) / 86400000,
      999
    );

    // Explicit days > 3650 clamp cleanly to 3650
    const node3 = makeEd25519Keypair();
    const capped = await onboard(harness, { eth, node: node3, withEmail: false, days: 5000 });
    assert.equal(
      (Date.parse(capped.delegation.expiresAt as string) - Date.parse(capped.delegation.issuedAt as string)) / 86400000,
      3650
    );

    assert.equal(DEFAULT_DELEGATION_DAYS, 365);
    assert.equal(MAX_DELEGATION_DAYS, 3650);
    assert.equal(clampDelegationDays(undefined), 365);
    assert.equal(clampDelegationDays(0), 365);
    assert.equal(clampDelegationDays(-1), 365);
    assert.equal(clampDelegationDays(1), 1);
    assert.equal(clampDelegationDays(999), 999);
    assert.equal(clampDelegationDays(3650), 3650);
    assert.equal(clampDelegationDays(3651), 3650);
  } finally {
    harness.close();
  }
});

test("onboarding verifies direct email proof bound to account via tinycloud.link/email-account-binding/v1", async () => {
  const harness = createTestHarness();
  try {
    const eth = makeEthSigner();
    const other = makeEthSigner();
    const node = makeEd25519Keypair();

    const wrongAccount = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        emailProof: mintDirectEmailProof(harness, { bindTo: other.accountDid }),
      },
    });
    assert.equal(wrongAccount.status, 403);
    assert.equal(wrongAccount.json!.error, "email_credential_wrong_account");

    const stale = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        emailProof: mintDirectEmailProof(harness, { bindTo: eth.accountDid, ageSeconds: 600 }),
      },
    });
    assert.equal(stale.status, 400);
    assert.equal(stale.json!.error, "email_credential_expired");

    const prep = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        emailProof: mintDirectEmailProof(harness, { bindTo: eth.accountDid, email: "carol@example.org" }),
      },
    });
    assert.equal(prep.status, 200, prep.text);
    assert.equal(prep.json!.email, "carol@example.org");
    assert.ok((prep.json!.message as string).includes("urn:tinycloud:sd-hash:"));

    const done = await callWorker(harness, "POST", "/api/v1/onboarding/complete", {
      body: {
        id: prep.json!.id,
        signature: await eth.signPersonalMessage(prep.json!.message as string),
      },
    });
    assert.equal(done.status, 200, done.text);
    const account = harness.db.sqlite
      .prepare("SELECT email, status FROM accounts WHERE root_did = ?")
      .get(eth.accountDid) as { email: string; status: string };
    assert.equal(account.email, "carol@example.org");
    assert.equal(account.status, "active");
  } finally {
    harness.close();
  }
});

test("start requests and nonce requests enforce single-use, lifetimes, rate limits, and uniform prepare response", async () => {
  const harness = createTestHarness();
  try {
    const node = makeEd25519Keypair();
    const eth = makeEthSigner();
    const sdJwt = mintHeldEmailSdJwt(harness, { accountDid: eth.accountDid });

    const invalidStart = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createNonceRequest(node),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        sdJwt,
      },
    });
    assert.equal(invalidStart.status, 400);
    assert.equal(invalidStart.json!.error, "start_request_invalid");

    const expiredStart = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: node.did,
        startRequest: await createStartRequest(node, { nowMs: harness.nowMs - 20 * 60 * 1000 }),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
        sdJwt,
      },
    });
    assert.equal(expiredStart.status, 410);
    assert.equal(expiredStart.json!.error, "start_request_expired");

    const startReq = await createStartRequest(node, { nowMs: harness.nowMs });
    const prep1 = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: { rootDid: eth.accountDid, nodeDid: node.did, startRequest: startReq, tosAccepted: true, tosVersion: TOS_VERSION, sdJwt },
    });
    const prep2 = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: { rootDid: eth.accountDid, nodeDid: node.did, startRequest: startReq, tosAccepted: true, tosVersion: TOS_VERSION, sdJwt },
    });
    assert.equal(prep1.status, 200);
    assert.equal(prep2.status, 200);

    const complete = await callWorker(harness, "POST", "/api/v1/onboarding/complete", {
      body: { id: prep2.json!.id, signature: await eth.signPersonalMessage(prep2.json!.message as string) },
    });
    assert.equal(complete.status, 200);

    const late = await callWorker(harness, "POST", "/api/v1/onboarding/complete", {
      body: { id: prep1.json!.id, signature: await eth.signPersonalMessage(prep1.json!.message as string) },
    });
    assert.equal(late.status, 410);
    assert.equal(late.json!.error, "start_request_used");

    // Nonce request checks
    const mismatchBody = await requestNonce(harness, node, { body: { node: makeEd25519Keypair().did } });
    assert.equal(mismatchBody.status, 400);
    assert.equal(mismatchBody.json!.error, "invalid_node");

    const nr = await createNonceRequest(node, { nowMs: harness.nowMs });
    const n1 = await requestNonce(harness, node, { nonceRequest: nr });
    assert.equal(n1.status, 200);
    assert.equal(n1.json!.audience, "did:web:tinycloud.link");
    const nrReplay = await requestNonce(harness, node, { nonceRequest: nr });
    assert.equal(nrReplay.status, 401);
    assert.equal(nrReplay.json!.error, "nonce_request_used");

    // Exhaust 20 live nonces -> 429 too_many_nonces, then rate limit at 30/min
    for (let i = 0; i < 19; i++) {
      assert.equal((await requestNonce(harness, node)).status, 200);
    }
    const twentyFirst = await requestNonce(harness, node);
    assert.equal(twentyFirst.status, 429);
    assert.equal(twentyFirst.json!.error, "too_many_nonces");

    // Pending onboarding requests capped at 5 per node
    const pNode = makeEd25519Keypair();
    for (let i = 0; i < 5; i++) {
      const r = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
        body: {
          rootDid: eth.accountDid,
          nodeDid: pNode.did,
          startRequest: await createStartRequest(pNode),
          tosAccepted: true,
          tosVersion: TOS_VERSION,
        },
      });
      assert.equal(r.status, 200);
    }
    const sixth = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
      body: {
        rootDid: eth.accountDid,
        nodeDid: pNode.did,
        startRequest: await createStartRequest(pNode),
        tosAccepted: true,
        tosVersion: TOS_VERSION,
      },
    });
    assert.equal(sixth.status, 429);
    assert.equal(sixth.json!.error, "too_many_pending");

    // Uniform prepare response for new, existing, and suspended accounts
    const banned = await onboard(harness, { email: "suspended@example.org" });
    await callWorker(harness, "POST", "/api/admin/ban", {
      body: { did: banned.eth.accountDid },
      headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
    });
    const shapes = new Set<string>();
    for (const rootDid of [makeEthSigner().accountDid, eth.accountDid, banned.eth.accountDid]) {
      const n = makeEd25519Keypair();
      const res = await callWorker(harness, "POST", "/api/v1/onboarding/prepare", {
        body: {
          rootDid,
          nodeDid: n.did,
          startRequest: await createStartRequest(n),
          tosAccepted: true,
          tosVersion: TOS_VERSION,
        },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json!.email, null);
      shapes.add(Object.keys(res.json!).sort().join(","));
    }
    assert.equal(shapes.size, 1);
  } finally {
    harness.close();
  }
});

test("compact UCAN invocation checks reject malformed, mismatched, replayed, and unapproved invocations", async () => {
  const harness = createTestHarness();
  try {
    const who = await onboard(harness);
    const other = await onboard(harness);
    const claimBody = { lanIps: ["192.168.1.50"] };

    const ok = await invoke(harness, who, "PUT", "/v1/names/mynode", claimBody, "names/mynode", "tinycloud.link/claim");
    assert.equal(ok.status, 201, ok.text);

    const expectFail = async (res: Awaited<ReturnType<typeof invoke>>, status: number, code: string) => {
      assert.equal(res.status, status, res.text);
      assert.equal(res.json!.error, code, res.text);
    };
    const put = (opts?: Parameters<typeof invoke>[7]) =>
      invoke(harness, who, "PUT", "/v1/names/mynode", claimBody, "names/mynode", "tinycloud.link/claim", opts);

    // Missing auth
    const missing = await callWorker(harness, "PUT", "/v1/names/mynode", { body: claimBody });
    assert.equal(missing.status, 401);
    assert.equal(missing.json!.error, "invocation_required");

    await expectFail(await put({ foreignSigner: makeEd25519Keypair() }), 401, "invalid_invocation");
    await expectFail(
      await put({ tamperPayload: { [`tinycloud:link:${who.delegation.rootDid}/*`]: { "tinycloud.link/claim": [{}] } } }),
      401,
      "invalid_invocation"
    );
    await expectFail(await put({ bodySha256: EMPTY_SHA256 }), 401, "body_hash_mismatch");
    await expectFail(await put({ factPath: "/v1/names/other" }), 401, "invocation_mismatch");

    const nowSec = Math.floor(harness.nowMs / 1000);
    await expectFail(await put({ nbf: nowSec - 200, exp: nowSec - 150 }), 401, "invocation_expired");
    await expectFail(await put({ nbf: nowSec + 300, exp: nowSec + 330 }), 401, "invocation_expired");
    await expectFail(await put({ audience: "did:web:example.org" }), 401, "wrong_audience");
    await expectFail(
      await put({ attenuation: { [`tinycloud:link:${who.delegation.rootDid}/*`]: { "tinycloud.link/claim": [{}] } } }),
      401,
      "wrong_capability"
    );
    await expectFail(
      await put({
        attenuation: {
          [`tinycloud:link:${other.delegation.rootDid}/names/mynode`]: { "tinycloud.link/claim": [{}] },
        },
      }),
      401,
      "wrong_capability"
    );
    await expectFail(
      await put({
        attenuation: {
          [`tinycloud:link:${who.delegation.rootDid}/names/mynode`]: { "tinycloud.link/delete": [{}] },
        },
      }),
      401,
      "wrong_capability"
    );
    await expectFail(await put({ proofs: [other.delegation.cid as string] }), 403, "delegation_required");
    await expectFail(await put({ nonce: "never-issued-nonce-000000000000" }), 401, "nonce_invalid");

    // Nonce replay is refused
    const first = await put();
    assert.equal(first.status, 200, first.text);
    const replay = await callWorker(harness, "PUT", "/v1/names/mynode", {
      body: first.bodyText,
      headers: { Authorization: `Bearer ${first.authorization}` },
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.json!.error, "nonce_invalid");

    // Stale ToS prompts renewal
    harness.db.sqlite
      .prepare("UPDATE accounts SET tos_version = '2000-01-01' WHERE root_did = ?")
      .run(who.eth.accountDid);
    await expectFail(await put(), 403, "tos_update_required");
  } finally {
    harness.close();
  }
});

test("names CRUD, public GET redaction, cooldown, plan caps, rate limits, and cert issuance", async () => {
  const harness = createTestHarness({ nameReleaseCooldownMs: 60_000 });
  try {
    const alice = await onboard(harness, { email: "alice@example.org" });
    const bob = await onboard(harness, { email: "bob@example.org" });

    // Claim with RFC 6598 + RFC 1918 + IPv6 ULA
    const claim = await invoke(
      harness,
      alice,
      "PUT",
      "/v1/names/livingroom",
      { lanIps: ["192.168.1.5", "100.64.1.2", "fd00::1"] },
      "names/livingroom",
      "tinycloud.link/claim"
    );
    assert.equal(claim.status, 201, claim.text);
    assert.equal(claim.json!.status, "created");
    assert.equal(claim.json!.ownerDid, alice.eth.accountDid);
    assert.equal(claim.json!.subject, alice.node.did);
    assert.deepEqual(harness.dnsProvider.addressRecords.get(fqdnForName("livingroom")), [
      "192.168.1.5",
      "100.64.1.2",
      "fd00::1",
    ]);

    // Public GET exposes name, subject (nodeDid), lanIps, updatedAt — never root_did or email
    const pub = await callWorker(harness, "GET", "/v1/names/livingroom");
    assert.equal(pub.status, 200);
    assert.deepEqual(Object.keys(pub.json!).sort(), ["lanIps", "name", "subject", "updatedAt"]);
    assert.equal(pub.json!.subject, alice.node.did);
    assert.equal(pub.text.includes(alice.eth.accountDid), false);
    assert.equal(pub.text.includes("alice@example.org"), false);

    // Different owner cannot claim existing name
    const conflict = await invoke(
      harness,
      bob,
      "PUT",
      "/v1/names/livingroom",
      { lanIps: ["192.168.1.9"] },
      "names/livingroom",
      "tinycloud.link/claim"
    );
    assert.equal(conflict.status, 409);

    // Different owner cannot delete
    const badDel = await invoke(
      harness,
      bob,
      "DELETE",
      "/v1/names/livingroom",
      undefined,
      "names/livingroom",
      "tinycloud.link/delete"
    );
    assert.equal(badDel.status, 403);

    // Cert issuance works for RSA & ECDSA, rejects mismatch, enforces 5/day limit
    const rsaCsr = await createTestCsr(fqdnForName("livingroom"));
    const cert1 = await invoke(
      harness,
      alice,
      "POST",
      "/v1/certs/livingroom",
      { csr: rsaCsr },
      "names/livingroom",
      "tinycloud.link/cert"
    );
    assert.equal(cert1.status, 200, cert1.text);
    assert.match(cert1.json!.certChainPem as string, /BEGIN CERTIFICATE/);

    const badCsr = await createTestEcCsr(fqdnForName("wrongname"));
    const badCert = await invoke(
      harness,
      alice,
      "POST",
      "/v1/certs/livingroom",
      { csr: badCsr },
      "names/livingroom",
      "tinycloud.link/cert"
    );
    assert.equal(badCert.status, 400);

    const ecCsr = await createTestEcCsr(fqdnForName("livingroom"));
    for (let i = 0; i < 4; i++) {
      assert.equal(
        (
          await invoke(
            harness,
            alice,
            "POST",
            "/v1/certs/livingroom",
            { csr: ecCsr },
            "names/livingroom",
            "tinycloud.link/cert"
          )
        ).status,
        200
      );
    }
    const sixthCert = await invoke(
      harness,
      alice,
      "POST",
      "/v1/certs/livingroom",
      { csr: ecCsr },
      "names/livingroom",
      "tinycloud.link/cert"
    );
    assert.equal(sixthCert.status, 429);

    // Delete removes record, removes DNS, sets cooldown
    const del = await invoke(
      harness,
      alice,
      "DELETE",
      "/v1/names/livingroom",
      undefined,
      "names/livingroom",
      "tinycloud.link/delete"
    );
    assert.equal(del.status, 200);
    assert.equal(harness.dnsProvider.addressRecords.has(fqdnForName("livingroom")), false);
    assert.equal((await callWorker(harness, "GET", "/v1/names/livingroom")).status, 404);

    // During cooldown: other account gets 409, previous owner can reclaim immediately
    const otherDuringCooldown = await invoke(
      harness,
      bob,
      "PUT",
      "/v1/names/livingroom",
      { lanIps: ["10.0.0.1"] },
      "names/livingroom",
      "tinycloud.link/claim"
    );
    assert.equal(otherDuringCooldown.status, 409);
    assert.ok(otherDuringCooldown.json!.cooldownUntil);

    const reclaim = await invoke(
      harness,
      alice,
      "PUT",
      "/v1/names/livingroom",
      { lanIps: ["10.0.0.2"] },
      "names/livingroom",
      "tinycloud.link/claim"
    );
    assert.equal(reclaim.status, 201);

    // Plan caps: free=5, paid=50
    for (const n of ["name-2", "name-3", "name-4", "name-5"]) {
      assert.equal(
        (await invoke(harness, alice, "PUT", `/v1/names/${n}`, { lanIps: ["10.0.0.3"] }, `names/${n}`, "tinycloud.link/claim")).status,
        201
      );
    }
    const overFree = await invoke(
      harness,
      alice,
      "PUT",
      "/v1/names/name-6",
      { lanIps: ["10.0.0.3"] },
      "names/name-6",
      "tinycloud.link/claim"
    );
    assert.equal(overFree.status, 403);
    assert.equal(overFree.json!.error, "name_limit_reached");
    assert.equal(overFree.json!.limit, 5);

    const upgrade = await callWorker(harness, "POST", "/api/admin/plan", {
      body: { did: alice.eth.accountDid, plan: "paid" },
      headers: { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` },
    });
    assert.equal(upgrade.status, 200);
    assert.equal(upgrade.json!.nameLimit, 50);

    const sixthPaid = await invoke(
      harness,
      alice,
      "PUT",
      "/v1/names/name-6",
      { lanIps: ["10.0.0.3"] },
      "names/name-6",
      "tinycloud.link/claim"
    );
    assert.equal(sixthPaid.status, 201);

    // 30/day name update rate limit (advance simulated clock by 65s every 10 calls to stay within 30/min nonce window)
    for (let i = 0; i < 29; i++) {
      if (i % 10 === 0) harness.setNow(harness.nowMs + 65_000);
      assert.equal(
        (
          await invoke(
            harness,
            alice,
            "PUT",
            "/v1/names/name-6",
            { lanIps: ["10.0.0.4"] },
            "names/name-6",
            "tinycloud.link/claim"
          )
        ).status,
        200
      );
    }
    const rateLimited = await invoke(
      harness,
      alice,
      "PUT",
      "/v1/names/name-6",
      { lanIps: ["10.0.0.5"] },
      "names/name-6",
      "tinycloud.link/claim"
    );
    assert.equal(rateLimited.status, 429);
  } finally {
    harness.close();
  }
});

test("GENERATED_NAMES_ONLY requires tc-<12 base32 chars> for new claims", async () => {
  const harness = createTestHarness({ generatedNamesOnly: true });
  try {
    const who = await onboard(harness);
    const custom = await invoke(
      harness,
      who,
      "PUT",
      "/v1/names/my-custom-name",
      { lanIps: ["10.0.0.1"] },
      "names/my-custom-name",
      "tinycloud.link/claim"
    );
    assert.equal(custom.status, 400);

    const gen = generateNameLabel();
    const ok = await invoke(
      harness,
      who,
      "PUT",
      `/v1/names/${gen}`,
      { lanIps: ["10.0.0.1"] },
      `names/${gen}`,
      "tinycloud.link/claim"
    );
    assert.equal(ok.status, 201);
  } finally {
    harness.close();
  }
});

test("pages: /health, /terms, /terms.md, /start (no raw SIWE <pre>), /start/start.js, and /start/openkey.js", async () => {
  const harness = createTestHarness();
  try {
    const health = await callWorker(harness, "GET", "/health");
    assert.equal(health.status, 200);
    assert.deepEqual(health.json, { ok: true });

    const terms = await callWorker(harness, "GET", "/terms");
    assert.equal(terms.status, 200);
    assert.ok(terms.text.includes(TOS_VERSION));

    const termsMd = await callWorker(harness, "GET", "/terms.md");
    assert.equal(termsMd.status, 200);
    assert.equal(termsMd.headers.get("x-tinycloud-terms-version"), TOS_VERSION);
    assert.equal(termsMd.headers.get("x-tinycloud-terms-sha256"), await tosHash());

    const node = makeEd25519Keypair();
    const req = await createStartRequest(node);
    const start = await callWorker(
      harness,
      "GET",
      `/start?node=${encodeURIComponent(node.did)}&req=${encodeURIComponent(req)}&name=home&days=180&renew=1`
    );
    assert.equal(start.status, 200);
    assert.ok(start.text.includes(nodeCode(node.did)));
    assert.ok(start.text.includes(req));
    assert.ok(start.text.includes("home"));
    assert.ok(start.text.includes("180 days"));
    assert.ok(start.text.includes("Renew your node"));
    assert.ok(start.text.includes("Step 1 of 3"));
    assert.equal(start.text.includes("<pre"), false, "must not render raw SIWE <pre> box");
    assert.equal(start.text.includes("message-box"), false);

    const csp = start.headers.get("content-security-policy") || "";
    for (const origin of ["https://openkey.so", "https://api.openkey.so", "https://witness.credentials.org", "https://credentials.org", "https://*.tinycloud.xyz"]) {
      assert.ok(csp.includes(origin), `CSP missing ${origin}`);
    }

    // ?agent= param fallback works and omits days -> defaults to 365 days
    const agentFallback = await callWorker(
      harness,
      "GET",
      `/start?agent=${encodeURIComponent(node.did)}&req=${encodeURIComponent(req)}`
    );
    assert.equal(agentFallback.status, 200);
    assert.ok(agentFallback.text.includes(nodeCode(node.did)));
    assert.ok(agentFallback.text.includes("365 days"));

    // Over-max days query clamps cleanly to 3650 days
    const clampedStart = await callWorker(
      harness,
      "GET",
      `/start?node=${encodeURIComponent(node.did)}&req=${encodeURIComponent(req)}&days=5000`
    );
    assert.equal(clampedStart.status, 200);
    assert.ok(clampedStart.text.includes("3650 days"));

    // Missing start request renders incomplete page
    const bare = await callWorker(harness, "GET", `/start?node=${encodeURIComponent(node.did)}`);
    assert.equal(bare.status, 200);
    assert.equal(bare.text.includes(nodeCode(node.did)), false);

    // Escapes HTML parameters safely
    const escaped = await callWorker(
      harness,
      "GET",
      `/start?node=${encodeURIComponent('"><script>alert(1)</script>')}`
    );
    assert.equal(escaped.status, 200);
    assert.equal(escaped.text.includes("<script>alert(1)"), false);

    const startJs = await callWorker(harness, "GET", "/start/start.js");
    assert.equal(startJs.status, 200);
    assert.equal(startJs.text, START_CLIENT_JS);

    const missingOpenkey = await callWorker(harness, "GET", "/start/openkey.js");
    assert.equal(missingOpenkey.status, 503);
    harness.assets.set("/start/openkey.js", "export const ok = true;");
    const okOpenkey = await callWorker(harness, "GET", "/start/openkey.js");
    assert.equal(okOpenkey.status, 200);
    assert.equal(okOpenkey.text, "export const ok = true;");
  } finally {
    harness.close();
  }
});

test("admin ban/unban cascade, takedown/restore, revoke, and self-revocation enforce standing and DNS cleanup", async () => {
  const harness = createTestHarness();
  try {
    const adminHeaders = { Authorization: `Bearer ${harness.env.ADMIN_TOKEN}` };
    const first = await onboard(harness, { email: "eve@example.org" });
    const second = await onboard(harness, { email: "eve@example.org" });

    assert.equal(
      (
        await invoke(
          harness,
          first,
          "PUT",
          "/v1/names/eve-one",
          { lanIps: ["192.168.1.10"] },
          "names/eve-one",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );
    assert.equal(
      (
        await invoke(
          harness,
          second,
          "PUT",
          "/v1/names/eve-two",
          { lanIps: ["192.168.1.11"] },
          "names/eve-two",
          "tinycloud.link/claim"
        )
      ).status,
      201
    );

    // Unauthorized admin calls are rejected
    assert.equal((await callWorker(harness, "POST", "/api/admin/ban", { body: { email: "eve@example.org" } })).status, 401);

    // Banning account DID cascades to shared email and suspends both accounts + names + DNS
    const ban = await callWorker(harness, "POST", "/api/admin/ban", {
      body: { did: first.eth.accountDid, reason: "policy" },
      headers: adminHeaders,
    });
    assert.equal(ban.status, 200, ban.text);
    assert.deepEqual(ban.json!.alsoBannedEmails, ["eve@example.org"]);
    assert.deepEqual([...(ban.json!.suspendedNames as string[])].sort(), ["eve-one", "eve-two"]);
    assert.equal(harness.dnsProvider.addressRecords.has(fqdnForName("eve-one")), false);
    assert.equal(harness.dnsProvider.addressRecords.has(fqdnForName("eve-two")), false);
    assert.equal((await callWorker(harness, "GET", "/v1/names/eve-one")).status, 404);

    // Banned account invocations fail with neutral not_permitted
    const blocked = await invoke(
      harness,
      second,
      "PUT",
      "/v1/names/eve-three",
      { lanIps: ["10.0.0.9"] },
      "names/eve-three",
      "tinycloud.link/claim"
    );
    assert.equal(blocked.status, 403);
    assert.equal(blocked.json!.error, "not_permitted");

    // Self-revocation still succeeds even when account is banned (checkStanding: false)
    const selfRevoke = await invoke(
      harness,
      second,
      "DELETE",
      `/api/v1/nodes/${encodeURIComponent(second.node.did)}/delegation`,
      undefined,
      `nodes/${second.node.did}/delegation`,
      "tinycloud.link/delete"
    );
    assert.equal(selfRevoke.status, 200, selfRevoke.text);
    assert.deepEqual(selfRevoke.json!.revoked, [second.delegation.cid]);

    // Unbanning account lifts cascade and restores non-taken-down names & DNS
    const unban = await callWorker(harness, "POST", "/api/admin/unban", {
      body: { did: first.eth.accountDid },
      headers: adminHeaders,
    });
    assert.equal(unban.status, 200, unban.text);
    assert.deepEqual(unban.json!.alsoUnbannedEmails, ["eve@example.org"]);
    assert.deepEqual([...(unban.json!.restoredNames as string[])].sort(), ["eve-one", "eve-two"]);
    assert.equal((await callWorker(harness, "GET", "/v1/names/eve-one")).status, 200);
    assert.deepEqual(harness.dnsProvider.addressRecords.get(fqdnForName("eve-one")), ["192.168.1.10"]);

    // Takedown removes name & DNS and blocks re-claim; restore brings it back
    const td = await callWorker(harness, "POST", "/api/admin/takedown", {
      body: { name: "eve-one", reason: "report" },
      headers: adminHeaders,
    });
    assert.equal(td.status, 200);
    assert.equal(harness.dnsProvider.addressRecords.has(fqdnForName("eve-one")), false);
    assert.equal(
      (
        await invoke(
          harness,
          first,
          "PUT",
          "/v1/names/eve-one",
          { lanIps: ["192.168.1.10"] },
          "names/eve-one",
          "tinycloud.link/claim"
        )
      ).status,
      403
    );

    const info = await callWorker(harness, "GET", "/api/admin/name/eve-one", { headers: adminHeaders });
    assert.equal(info.status, 200);
    assert.equal((info.json!.takedown as { reason: string }).reason, "report");
    assert.deepEqual(info.json!.tunnel, { connected: false });

    const restore = await callWorker(harness, "POST", "/api/admin/restore", {
      body: { name: "eve-one" },
      headers: adminHeaders,
    });
    assert.equal(restore.status, 200);
    assert.equal(restore.json!.status, "active");
    assert.equal((await callWorker(harness, "GET", "/v1/names/eve-one")).status, 200);
    assert.deepEqual(harness.dnsProvider.addressRecords.get(fqdnForName("eve-one")), ["192.168.1.10"]);

    // Admin revoke by CID ends delegation
    const rev = await callWorker(harness, "POST", "/api/admin/revoke", {
      body: { cid: first.delegation.cid },
      headers: adminHeaders,
    });
    assert.equal(rev.status, 200);
    assert.deepEqual(rev.json!.revoked, [first.delegation.cid]);
    assert.equal((await requestNonce(harness, first.node)).status, 403);
  } finally {
    harness.close();
  }
});
