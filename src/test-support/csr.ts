import { webcrypto } from "node:crypto";
import * as x509 from "@peculiar/x509";

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

export type TestAltName =
  | string
  | { type: "dns" | "ip" | "url" | "email"; value: string };

function mapAltNames(altNames: TestAltName[]): x509.JsonGeneralName[] {
  return altNames.map((entry) =>
    typeof entry === "string"
      ? { type: "dns", value: entry }
      : { type: entry.type, value: entry.value }
  );
}

/** Builds a real PKCS#10 RSA-2048 CSR PEM for tests using @peculiar/x509 + WebCrypto. */
export async function createTestCsr(
  commonName: string,
  altNames: TestAltName[] = [commonName]
): Promise<string> {
  const keys = await webcrypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: `CN=${commonName}`,
    keys,
    signingAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    extensions: [new x509.SubjectAlternativeNameExtension(mapAltNames(altNames))],
  });
  return csr.toString("pem");
}

/** Builds a real PKCS#10 ECDSA P-256 CSR PEM for tests using @peculiar/x509 + WebCrypto. */
export async function createTestEcCsr(
  commonName: string,
  altNames: TestAltName[] = [commonName]
): Promise<string> {
  const keys = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: `CN=${commonName}`,
    keys,
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
    extensions: [new x509.SubjectAlternativeNameExtension(mapAltNames(altNames))],
  });
  return csr.toString("pem");
}
