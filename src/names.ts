import * as x509 from "@peculiar/x509";
import { isPrivateAddress } from "./ip.js";

export const DOMAIN_SUFFIX = "local.tinycloud.link";
export const REMOTE_DOMAIN_SUFFIX = "tinycloud.link";
export const MAX_LAN_IPS = 8;
export const DEFAULT_NAME_RELEASE_COOLDOWN_MS = 7 * 24 * 60 * 60 * 1000;
export const NAME_LIMITS = Object.freeze({ free: 5, paid: 50 });

export function fqdnForName(name: string): string {
  return `${name}.${DOMAIN_SUFFIX}`;
}

export function remoteFqdnForName(name: string): string {
  return `${name}.${REMOTE_DOMAIN_SUFFIX}`;
}

const NAME_LABEL_PATTERN = /^[a-z0-9]([a-z0-9-]{1,30}[a-z0-9])?$/;
export const GENERATED_NAME_PATTERN = /^tc-[a-z2-7]{12}$/;
const GENERATED_NAME_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

export function isGeneratedNameLabel(name: string): boolean {
  return GENERATED_NAME_PATTERN.test(name.toLowerCase());
}

/** Generates a DNS-safe random node label (`tc-<12 lowercase base32 chars>`). */
export function generateNameLabel(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  let suffix = "";
  for (const byte of bytes) {
    suffix += GENERATED_NAME_ALPHABET[byte & 31];
  }
  return `tc-${suffix}`;
}

export const RESERVED_NAMES: ReadonlySet<string> = new Set([
  "www",
  "api",
  "admin",
  "root",
  "mail",
  "ftp",
  "ns",
  "ns1",
  "ns2",
  "localhost",
  "local",
  "tinycloud",
  "status",
  "docs",
  "app",
  "dashboard",
  "cert",
  "certs",
  "acme",
  "dns",
  "health",
  "attestation",
  "v1",
  "test",
  "staging",
  "start",
  "terms",
  "openkey",
]);

export class NameError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NameError";
  }
}

export function validateNameLabel(name: unknown): string {
  if (typeof name !== "string") {
    throw new NameError("name must be a string");
  }
  const lower = name.toLowerCase();
  if (lower.length < 3 || lower.length > 32) {
    throw new NameError("name must be 3-32 characters");
  }
  if (!NAME_LABEL_PATTERN.test(lower)) {
    throw new NameError(
      "name must be a dns-safe label (lowercase letters, digits, hyphens; cannot start or end with a hyphen)"
    );
  }
  if (lower.startsWith("xn--")) {
    throw new NameError('name must not be a punycode ("xn--") label');
  }
  if (RESERVED_NAMES.has(lower)) {
    throw new NameError(`name "${lower}" is reserved`);
  }
  return lower;
}

export function validateLanIps(lanIps: unknown): string[] {
  if (!Array.isArray(lanIps) || lanIps.length === 0) {
    throw new NameError("lanIps must be a non-empty array");
  }
  if (lanIps.length > MAX_LAN_IPS) {
    throw new NameError(`lanIps must contain at most ${MAX_LAN_IPS} addresses`);
  }
  for (const ip of lanIps) {
    if (typeof ip !== "string" || !isPrivateAddress(ip)) {
      throw new NameError(`lanIps entry is not a private-range IPv4/IPv6 address: ${String(ip)}`);
    }
  }
  return [...(lanIps as string[])];
}

const SUBJECT_ALT_NAME_OID = "2.5.29.17";

/**
 * Verifies that the CSR's CN and complete SAN set match `expectedDomain`
 * as a single dNSName entry.
 */
export function assertCsrMatchesDomain(csrPem: string, expectedDomain: string): void {
  if (typeof csrPem !== "string" || !csrPem.includes("BEGIN CERTIFICATE REQUEST")) {
    throw new NameError("csr must be a PEM-encoded PKCS#10 certificate request");
  }
  let csr: x509.Pkcs10CertificateRequest;
  try {
    csr = new x509.Pkcs10CertificateRequest(csrPem);
  } catch {
    throw new NameError("csr must be a valid PEM-encoded PKCS#10 certificate request");
  }

  const cn = csr.subjectName.getField("CN")[0];
  const sanExtension = csr.extensions.find((ext) => ext.type === SUBJECT_ALT_NAME_OID);
  const altNames =
    sanExtension instanceof x509.SubjectAlternativeNameExtension ? sanExtension.names.items : [];
  for (const entry of altNames) {
    if (entry.type !== "dns") {
      throw new NameError(
        `csr subjectAltName must contain only a dNSName entry for ${expectedDomain} (found an entry of type ${entry.type})`
      );
    }
  }
  const sanNames = altNames.map((entry) => entry.value);
  const names = new Set<string>([...(cn ? [cn] : []), ...sanNames]);

  if (names.size === 0) {
    throw new NameError("csr must include a CN or subjectAltName DNS entry");
  }
  if (names.size > 1 || !names.has(expectedDomain)) {
    throw new NameError(`csr CN/SAN must be exactly ${expectedDomain}`);
  }
}
