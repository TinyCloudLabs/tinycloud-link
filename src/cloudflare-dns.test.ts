import assert from "node:assert/strict";
import test from "node:test";
import { CloudflareDnsProvider } from "./dns/cloudflare.js";

interface RecordedRequest {
  method: string;
  url: string;
  body: unknown;
}

function mockCloudflareFetch(opts?: {
  listedAddressRecords?: Array<{ id: string; name?: string }>;
  createdId?: string;
}) {
  const requests: RecordedRequest[] = [];
  let seq = 0;

  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    requests.push({ method, url, body });

    if (method === "GET") {
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          result: opts?.listedAddressRecords ?? [],
        }),
        { status: 200 }
      );
    }

    if (method === "POST") {
      const id = opts?.createdId ?? `rec-${++seq}`;
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          result: { id, name: (body as { name?: string })?.name },
        }),
        { status: 200 }
      );
    }

    if (method === "DELETE") {
      return new Response(JSON.stringify({ success: true, errors: [], result: { id: "deleted" } }), {
        status: 200,
      });
    }

    throw new Error(`Unexpected Cloudflare request: ${method} ${url}`);
  }) as typeof fetch;

  return { fetch: fetchImpl, requests };
}

test("CloudflareDnsProvider supports *.local.tinycloud.link address and session-created TXT records", async () => {
  const mock = mockCloudflareFetch({
    listedAddressRecords: [{ id: "old-a-1", name: "mynode.local.tinycloud.link" }],
  });
  const provider = new CloudflareDnsProvider({
    apiToken: "cf-test-token",
    zoneId: "zone-123",
    fetch: mock.fetch,
  });

  await provider.upsertAddressRecords("mynode.local.tinycloud.link", ["192.168.1.10", "fd00::1"]);
  const txt = await provider.createTxtRecord("_acme-challenge.mynode.local.tinycloud.link", "challenge-val");
  assert.equal(txt.id, "rec-3");
  await provider.deleteTxtRecord("_acme-challenge.mynode.local.tinycloud.link", txt.id);

  const creates = mock.requests.filter((r) => r.method === "POST");
  assert.equal(creates.length, 3);
  const deletes = mock.requests.filter((r) => r.method === "DELETE");
  assert.equal(deletes.length, 3);
  assert.equal(
    deletes[2].url,
    "https://api.cloudflare.com/client/v4/zones/zone-123/dns_records/rec-3"
  );
});

test("CloudflareDnsProvider rejects FQDNs outside *.local.tinycloud.link without calling fetch", async () => {
  const mock = mockCloudflareFetch();
  const provider = new CloudflareDnsProvider({
    apiToken: "cf-test-token",
    zoneId: "zone-123",
    fetch: mock.fetch,
  });

  const outOfScope = [
    "tinycloud.link",
    "api.tinycloud.link",
    "local.tinycloud.link",
    "_acme-challenge.tinycloud.link",
    "_acme-challenge.api.tinycloud.link",
    "*.local.tinycloud.link",
    "a.b.local.tinycloud.link",
    "mynode.local.tinycloud.link.",
    "MYNODE.local.tinycloud.link",
    `${"a".repeat(64)}.local.tinycloud.link`,
    "_acme-challenge._acme-challenge.mynode.local.tinycloud.link",
  ];

  for (const fqdn of outOfScope) {
    await assert.rejects(() => provider.upsertAddressRecords(fqdn, ["192.168.1.1"]), /outside \*\.local\.tinycloud\.link/);
    await assert.rejects(() => provider.deleteAddressRecords(fqdn), /outside \*\.local\.tinycloud\.link/);
    await assert.rejects(() => provider.createTxtRecord(fqdn, "val"), /outside \*\.local\.tinycloud\.link/);
    await assert.rejects(() => provider.deleteTxtRecord(fqdn, "rec-1"), /outside \*\.local\.tinycloud\.link/);
  }

  assert.equal(mock.requests.length, 0);
});

test("CloudflareDnsProvider refuses deleting TXT records not created in this request or already deleted", async () => {
  const mock = mockCloudflareFetch();
  const provider = new CloudflareDnsProvider({
    apiToken: "cf-test-token",
    zoneId: "zone-123",
    fetch: mock.fetch,
  });

  await assert.rejects(
    () => provider.deleteTxtRecord("_acme-challenge.mynode.local.tinycloud.link", "foreign-record-id"),
    /not created by this request/
  );
  assert.equal(mock.requests.length, 0);

  const created = await provider.createTxtRecord("_acme-challenge.mynode.local.tinycloud.link", "val");
  await assert.rejects(
    () => provider.deleteTxtRecord("_acme-challenge.other.local.tinycloud.link", created.id),
    /not created by this request/
  );
  assert.equal(mock.requests.filter((r) => r.method === "DELETE").length, 0);

  await provider.deleteTxtRecord("_acme-challenge.mynode.local.tinycloud.link", created.id);
  assert.equal(mock.requests.filter((r) => r.method === "DELETE").length, 1);

  await assert.rejects(
    () => provider.deleteTxtRecord("_acme-challenge.mynode.local.tinycloud.link", created.id),
    /not created by this request/
  );
  assert.equal(mock.requests.filter((r) => r.method === "DELETE").length, 1);
});

test("CloudflareDnsProvider refuses deleting returned address records with unexpected names", async () => {
  const mock = mockCloudflareFetch({
    listedAddressRecords: [{ id: "rec-api", name: "api.tinycloud.link" }],
  });
  const provider = new CloudflareDnsProvider({
    apiToken: "cf-test-token",
    zoneId: "zone-123",
    fetch: mock.fetch,
  });

  await assert.rejects(
    () => provider.deleteAddressRecords("mynode.local.tinycloud.link"),
    /unexpected DNS record name/
  );
  assert.equal(mock.requests.filter((r) => r.method === "DELETE").length, 0);
});
