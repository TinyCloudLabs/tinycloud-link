import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import test from "node:test";
import * as x509 from "@peculiar/x509";
import { fromBase64Url, toBase64Url } from "@tinycloud/share-envelope";
import { WebCryptoAcmeIssuer } from "./acme.js";
import { InMemoryDnsProvider } from "./dns/memory.js";
import { createTestCsr, createTestEcCsr } from "./test-support/csr.js";
import { createD1 } from "./test-support/worker-harness.js";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

interface FakeAcmeState {
  nonceCounter: number;
  validNonces: Set<string>;
  failBadNonceOnce: boolean;
  failFinalize: boolean;
  newAccountCount: number;
  verifiedJwsSignatures: number;
  expectedDnsTxtValues: string[];
  lastToken: string;
}

async function createMockAcmeFetch(
  dnsProvider: InMemoryDnsProvider,
  opts: {
    failBadNonceOnce?: boolean;
    failFinalize?: boolean;
    authorizationsOverride?: string[];
    authzIdentifier?: { type: string; value: string };
  } = {}
): Promise<{ fetch: typeof fetch; state: FakeAcmeState }> {
  const caKeys = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  let accountPublicKey: CryptoKey | null = null;
  let storedAccountJwk: JsonWebKey | null = null;
  let lastOrderCsrDer: Uint8Array | null = null;
  let authzValid = false;
  let orderValid = false;

  const state: FakeAcmeState = {
    nonceCounter: 0,
    validNonces: new Set<string>(),
    failBadNonceOnce: opts.failBadNonceOnce ?? false,
    failFinalize: opts.failFinalize ?? false,
    newAccountCount: 0,
    verifiedJwsSignatures: 0,
    expectedDnsTxtValues: [],
    lastToken: "token-xyz",
  };

  function mintNonce(): string {
    const n = `nonce-${++state.nonceCounter}`;
    state.validNonces.add(n);
    return n;
  }

  async function verifyJws(bodyText: string, requireKid: boolean) {
    const body = JSON.parse(bodyText) as { protected: string; payload: string; signature: string };
    const prot = JSON.parse(new TextDecoder().decode(fromBase64Url(body.protected))) as {
      alg: string;
      nonce: string;
      url: string;
      jwk?: JsonWebKey;
      kid?: string;
    };
    assert.equal(prot.alg, "ES256");

    if (state.failBadNonceOnce) {
      state.failBadNonceOnce = false;
      state.validNonces.delete(prot.nonce);
      return {
        badNonce: true,
        prot,
        payload: null as unknown,
      };
    }

    assert.ok(state.validNonces.has(prot.nonce), `unknown nonce: ${prot.nonce}`);
    state.validNonces.delete(prot.nonce);

    if (requireKid) {
      assert.equal(prot.kid, "https://fake-acme.test/acct/1");
    } else {
      assert.ok(prot.jwk);
      storedAccountJwk = prot.jwk;
      accountPublicKey = await webcrypto.subtle.importKey(
        "jwk",
        prot.jwk,
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"]
      );
    }

    assert.ok(accountPublicKey);
    const sigOk = await webcrypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      accountPublicKey,
      new Uint8Array(fromBase64Url(body.signature)),
      new TextEncoder().encode(`${body.protected}.${body.payload}`)
    );
    assert.equal(sigOk, true, "ACME ES256 JWS signature must verify");
    state.verifiedJwsSignatures += 1;

    const payload =
      body.payload === ""
        ? null
        : JSON.parse(new TextDecoder().decode(fromBase64Url(body.payload)));
    return { badNonce: false, prot, payload };
  }

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";

    if (url === "https://fake-acme.test/directory" && method === "GET") {
      return new Response(
        JSON.stringify({
          newNonce: "https://fake-acme.test/new-nonce",
          newAccount: "https://fake-acme.test/new-acct",
          newOrder: "https://fake-acme.test/new-order",
        }),
        { status: 200 }
      );
    }

    if (url === "https://fake-acme.test/new-nonce" && method === "HEAD") {
      return new Response(null, { status: 200, headers: { "Replay-Nonce": mintNonce() } });
    }

    if (url === "https://fake-acme.test/new-acct" && method === "POST") {
      const checked = await verifyJws(String(init?.body), false);
      if (checked.badNonce) {
        return new Response(JSON.stringify({ type: "urn:ietf:params:acme:error:badNonce" }), {
          status: 400,
          headers: { "Replay-Nonce": mintNonce() },
        });
      }
      state.newAccountCount += 1;
      return new Response(JSON.stringify({ status: "valid" }), {
        status: 201,
        headers: {
          "Replay-Nonce": mintNonce(),
          Location: "https://fake-acme.test/acct/1",
        },
      });
    }

    const checked = await verifyJws(String(init?.body), true);
    if (checked.badNonce) {
      return new Response(JSON.stringify({ type: "urn:ietf:params:acme:error:badNonce" }), {
        status: 400,
        headers: { "Replay-Nonce": mintNonce() },
      });
    }

    if (url === "https://fake-acme.test/new-order") {
      const p = checked.payload as { identifiers: Array<{ type: string; value: string }> };
      authzValid = false;
      orderValid = false;
      return new Response(
        JSON.stringify({
          status: "pending",
          identifiers: p.identifiers,
          authorizations: opts.authorizationsOverride ?? ["https://fake-acme.test/authz/1"],
          finalize: "https://fake-acme.test/order/1/finalize",
        }),
        {
          status: 201,
          headers: {
            "Replay-Nonce": mintNonce(),
            Location: "https://fake-acme.test/order/1",
          },
        }
      );
    }

    if (url === "https://fake-acme.test/authz/1") {
      return new Response(
        JSON.stringify({
          identifier: opts.authzIdentifier ?? { type: "dns", value: "mynode.local.tinycloud.link" },
          status: authzValid ? "valid" : "pending",
          challenges: [
            {
              type: "dns-01",
              url: "https://fake-acme.test/chall/1",
              status: authzValid ? "valid" : "pending",
              token: state.lastToken,
            },
          ],
        }),
        { status: 200, headers: { "Replay-Nonce": mintNonce() } }
      );
    }

    if (url === "https://fake-acme.test/chall/1") {
      // Verify the DNS-01 TXT value written to DnsProvider matches RFC 8555 §8.4
      assert.ok(storedAccountJwk);
      const thumbCanonical = JSON.stringify({
        crv: "P-256",
        kty: "EC",
        x: storedAccountJwk.x,
        y: storedAccountJwk.y,
      });
      const thumb = toBase64Url(
        new Uint8Array(
          await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(thumbCanonical))
        )
      );
      const expectedTxt = toBase64Url(
        new Uint8Array(
          await webcrypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(`${state.lastToken}.${thumb}`)
          )
        )
      );
      state.expectedDnsTxtValues.push(expectedTxt);
      const created = [...dnsProvider.txtRecords.values()].find((r) => r.value === expectedTxt);
      assert.ok(created, "DNS-01 TXT record must match RFC 8555 §8.4 digest");

      authzValid = true;
      return new Response(
        JSON.stringify({
          type: "dns-01",
          url: "https://fake-acme.test/chall/1",
          status: "valid",
          token: state.lastToken,
        }),
        { status: 200, headers: { "Replay-Nonce": mintNonce() } }
      );
    }

    if (url === "https://fake-acme.test/order/1/finalize") {
      if (state.failFinalize) {
        return new Response(JSON.stringify({ detail: "rejected" }), {
          status: 403,
          headers: { "Replay-Nonce": mintNonce() },
        });
      }
      const p = checked.payload as { csr: string };
      lastOrderCsrDer = fromBase64Url(p.csr);
      orderValid = true;
      return new Response(
        JSON.stringify({
          status: "processing",
          finalize: "https://fake-acme.test/order/1/finalize",
        }),
        {
          status: 200,
          headers: {
            "Replay-Nonce": mintNonce(),
            Location: "https://fake-acme.test/order/1",
          },
        }
      );
    }

    if (url === "https://fake-acme.test/order/1") {
      return new Response(
        JSON.stringify({
          status: orderValid ? "valid" : "processing",
          certificate: orderValid ? "https://fake-acme.test/cert/1" : undefined,
        }),
        { status: 200, headers: { "Replay-Nonce": mintNonce() } }
      );
    }

    if (url === "https://fake-acme.test/cert/1") {
      assert.ok(lastOrderCsrDer);
      const derCopy = new Uint8Array(lastOrderCsrDer.byteLength);
      derCopy.set(lastOrderCsrDer);
      const csr = new x509.Pkcs10CertificateRequest(derCopy);
      const cert = await x509.X509CertificateGenerator.create({
        serialNumber: "01",
        subject: csr.subjectName,
        issuer: "CN=Fake WebCrypto CA",
        notBefore: new Date(),
        notAfter: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000),
        signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
        publicKey: csr.publicKey,
        signingKey: caKeys.privateKey,
      });
      return new Response(cert.toString("pem"), {
        status: 200,
        headers: { "Replay-Nonce": mintNonce() },
      });
    }

    throw new Error(`Unexpected ACME request: ${method} ${url}`);
  }) as typeof fetch;

  return { fetch: mockFetch, state };
}

test("WebCrypto ACME issues RSA and ECDSA certificates, persists P-256 JWK in D1, and cleans up TXT records", async () => {
  const db = createD1();
  const dnsProvider = new InMemoryDnsProvider();
  const mock = await createMockAcmeFetch(dnsProvider);

  const issuer = new WebCryptoAcmeIssuer({
    db,
    dnsProvider,
    directoryUrl: "https://fake-acme.test/directory",
    email: "ops@tinycloud.xyz",
    fetch: mock.fetch,
    pollIntervalMs: 1,
    checkPropagation: async () => {},
  });

  const domain = "mynode.local.tinycloud.link";
  const rsaCsr = await createTestCsr(domain);
  const res1 = await issuer.issueCertificate({ csrPem: rsaCsr, domain });

  assert.match(res1.certChainPem, /BEGIN CERTIFICATE/);
  assert.equal(Number.isNaN(Date.parse(res1.notAfter)), false);
  assert.equal(dnsProvider.txtRecords.size, 0);
  assert.equal(mock.state.newAccountCount, 1);

  const stored = db.sqlite.prepare("SELECT * FROM acme_accounts WHERE id = 1").get() as {
    directory_url: string;
    account_url: string;
    jwk_json: string;
  };
  assert.equal(stored.directory_url, "https://fake-acme.test/directory");
  assert.equal(stored.account_url, "https://fake-acme.test/acct/1");
  assert.equal(JSON.parse(stored.jwk_json).crv, "P-256");

  // Second order (with a fresh instance reading from D1) reuses the persisted account JWK & account_url.
  const issuer2 = new WebCryptoAcmeIssuer({
    db,
    dnsProvider,
    directoryUrl: "https://fake-acme.test/directory",
    email: "ops@tinycloud.xyz",
    fetch: mock.fetch,
    pollIntervalMs: 1,
    checkPropagation: async () => {},
  });
  const ecCsr = await createTestEcCsr(domain);
  const res2 = await issuer2.issueCertificate({ csrPem: ecCsr, domain });
  assert.match(res2.certChainPem, /BEGIN CERTIFICATE/);
  assert.equal(mock.state.newAccountCount, 1);
  assert.equal(dnsProvider.txtRecords.size, 0);
});

test("WebCrypto ACME retries once on urn:ietf:params:acme:error:badNonce", async () => {
  const db = createD1();
  const dnsProvider = new InMemoryDnsProvider();
  const mock = await createMockAcmeFetch(dnsProvider, { failBadNonceOnce: true });

  const issuer = new WebCryptoAcmeIssuer({
    db,
    dnsProvider,
    directoryUrl: "https://fake-acme.test/directory",
    fetch: mock.fetch,
    pollIntervalMs: 1,
    checkPropagation: async () => {},
  });

  const domain = "mynode.local.tinycloud.link";
  const csr = await createTestEcCsr(domain);
  const res = await issuer.issueCertificate({ csrPem: csr, domain });
  assert.match(res.certChainPem, /BEGIN CERTIFICATE/);
  assert.equal(dnsProvider.txtRecords.size, 0);
});

test("WebCrypto ACME cleans up DNS-01 TXT records on finalize failure or propagation timeout", async () => {
  const db = createD1();
  const dnsProvider = new InMemoryDnsProvider();
  const mock = await createMockAcmeFetch(dnsProvider, { failFinalize: true });

  const failingIssuer = new WebCryptoAcmeIssuer({
    db,
    dnsProvider,
    directoryUrl: "https://fake-acme.test/directory",
    fetch: mock.fetch,
    pollIntervalMs: 1,
    checkPropagation: async () => {},
  });
  const domain = "mynode.local.tinycloud.link";
  await assert.rejects(() =>
    failingIssuer.issueCertificate({ csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----", domain })
  );
  assert.equal(dnsProvider.txtRecords.size, 0);

  const timeoutIssuer = new WebCryptoAcmeIssuer({
    db,
    dnsProvider,
    directoryUrl: "https://fake-acme.test/directory",
    fetch: mock.fetch,
    pollIntervalMs: 1,
    checkPropagation: async () => {
      throw new Error("timed out waiting for propagation");
    },
  });
  await assert.rejects(
    () => timeoutIssuer.issueCertificate({ csrPem: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----", domain }),
    /timed out/
  );
  assert.equal(dnsProvider.txtRecords.size, 0);
});

test("WebCrypto ACME requires a single authorization matching the requested domain", async () => {
  const domain = "mynode.local.tinycloud.link";
  const csrPem = await createTestEcCsr(domain);

  for (const authorizationsOverride of [
    [],
    ["https://fake-acme.test/authz/1", "https://fake-acme.test/authz/2"],
  ]) {
    const db = createD1();
    const dnsProvider = new InMemoryDnsProvider();
    const mock = await createMockAcmeFetch(dnsProvider, { authorizationsOverride });
    const issuer = new WebCryptoAcmeIssuer({
      db,
      dnsProvider,
      directoryUrl: "https://fake-acme.test/directory",
      fetch: mock.fetch,
      pollIntervalMs: 1,
      checkPropagation: async () => {},
    });
    await assert.rejects(
      () => issuer.issueCertificate({ csrPem, domain }),
      /expected exactly 1/
    );
    assert.equal(dnsProvider.txtRecords.size, 0);
  }

  for (const authzIdentifier of [
    { type: "dns", value: "api.tinycloud.link" },
    { type: "dns", value: "other.local.tinycloud.link" },
    { type: "ip", value: domain },
  ]) {
    const db = createD1();
    const dnsProvider = new InMemoryDnsProvider();
    const mock = await createMockAcmeFetch(dnsProvider, { authzIdentifier });
    const issuer = new WebCryptoAcmeIssuer({
      db,
      dnsProvider,
      directoryUrl: "https://fake-acme.test/directory",
      fetch: mock.fetch,
      pollIntervalMs: 1,
      checkPropagation: async () => {},
    });
    await assert.rejects(
      () => issuer.issueCertificate({ csrPem, domain }),
      /identifier mismatch/
    );
    assert.equal(dnsProvider.txtRecords.size, 0);
  }
});
