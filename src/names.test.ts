import assert from "node:assert/strict";
import test from "node:test";
import {
  GENERATED_NAME_PATTERN,
  NameError,
  assertCsrMatchesDomain,
  fqdnForName,
  generateNameLabel,
  isGeneratedNameLabel,
  remoteFqdnForName,
  validateLanIps,
  validateNameLabel,
} from "./names.js";
import { createTestCsr, createTestEcCsr } from "./test-support/csr.js";

test("validates DNS-safe name labels and rejects invalid/reserved/punycode names", () => {
  assert.equal(validateNameLabel("MyNode"), "mynode");
  assert.equal(validateNameLabel("living-room-1"), "living-room-1");
  assert.equal(fqdnForName("mynode"), "mynode.local.tinycloud.link");
  assert.equal(remoteFqdnForName("mynode"), "mynode.tinycloud.link");

  assert.throws(() => validateNameLabel("ab"), NameError);
  assert.throws(() => validateNameLabel("a".repeat(33)), NameError);
  assert.throws(() => validateNameLabel("-leading"), NameError);
  assert.throws(() => validateNameLabel("trailing-"), NameError);
  assert.throws(() => validateNameLabel("has_underscore"), NameError);
  assert.throws(() => validateNameLabel("xn--nxasmq6b"), /punycode/);
  for (const reserved of ["api", "www", "admin", "acme", "start", "terms"]) {
    assert.throws(() => validateNameLabel(reserved), /reserved/);
  }
});

test("generated name helper produces tc-<12 base32 chars> labels", () => {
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

test("validateLanIps accepts private IPv4/IPv6 up to 8 entries and rejects public/empty", () => {
  assert.deepEqual(validateLanIps(["192.168.1.5", "100.64.0.5", "fd00::1"]), [
    "192.168.1.5",
    "100.64.0.5",
    "fd00::1",
  ]);
  assert.throws(() => validateLanIps([]), /non-empty array/);
  assert.throws(() => validateLanIps(["8.8.8.8"]), /not a private-range/);
  assert.throws(() => validateLanIps(Array(9).fill("10.0.0.1")), /at most 8/);
});

test("csr domain check accepts an exact CN/SAN match for RSA and ECDSA P-256", async () => {
  const domain = fqdnForName("mynode");
  assert.throws(() => assertCsrMatchesDomain("", domain), NameError);
  assert.throws(() => assertCsrMatchesDomain("invalid", domain), NameError);

  const rsaCsr = await createTestCsr(domain);
  assert.doesNotThrow(() => assertCsrMatchesDomain(rsaCsr, domain));

  const ecCsr = await createTestEcCsr(domain);
  assert.doesNotThrow(() => assertCsrMatchesDomain(ecCsr, domain));
});

test("csr domain check rejects mismatched domains, extra SAN entries, and non-DNS SANs", async () => {
  const domain = fqdnForName("mynode");
  const rsaCsr = await createTestCsr(domain);
  assert.throws(() => assertCsrMatchesDomain(rsaCsr, fqdnForName("othernode")), NameError);

  const ecCsr = await createTestEcCsr(domain);
  assert.throws(() => assertCsrMatchesDomain(ecCsr, fqdnForName("othernode")), NameError);

  const extraSan = await createTestCsr(domain, [domain, "evil.example.com"]);
  assert.throws(() => assertCsrMatchesDomain(extraSan, domain), NameError);

  const ipSan = await createTestCsr(domain, [domain, { type: "ip", value: "8.8.8.8" }]);
  assert.throws(() => assertCsrMatchesDomain(ipSan, domain), /only a dNSName entry/);
});
