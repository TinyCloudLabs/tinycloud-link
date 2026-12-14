// Root delegation: a SIWE (EIP-4361) message with a ReCap resource, signed once by
// the owner's account (did:pkh:eip155:1) to the node's did:key, and stored as a CACAO.

import { verifyMessage } from "viem";
import { blake3 } from "@noble/hashes/blake3";
import { CID } from "multiformats/cid";
import { create as createDigest } from "multiformats/hashes/digest";
import { toBase64Url } from "@tinycloud/share-envelope";
import { parsePkhDid, toChecksumAddress } from "@tinycloud/sdk-core/held-credentials";
import { LINK_DOMAIN } from "./api-error.js";
import { nodeCode } from "./node-code.js";

export const ROOT_ABILITIES = Object.freeze([
  "tinycloud.link/cert",
  "tinycloud.link/claim",
  "tinycloud.link/delete",
  "tinycloud.link/tunnel",
] as const);

export const DEFAULT_DELEGATION_DAYS = 365;
export const MAX_DELEGATION_DAYS = 3650;
export const SD_HASH_RESOURCE_PREFIX = "urn:tinycloud:sd-hash:";

const RECAP_STATEMENT = "I further authorize the stated URI to perform the following actions on my behalf:";
const DID_KEY_ED25519 = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;

export type RootAttenuation = Record<string, Record<string, Array<Record<string, never>>>>;

export interface RootDelegationPayload {
  aud: string;
  domain: string;
  exp: string;
  iat: string;
  iss: string;
  nonce: string;
  resources: string[];
  statement: string;
  version: 1;
}

export function canonicalRootDid(did: unknown): string | null {
  const parsed = parsePkhDid(String(did || ""));
  if (!parsed || parsed.chainId !== "1") return null;
  return `did:pkh:eip155:1:${toChecksumAddress(parsed.address)}`;
}

export function isNodeDid(did: unknown): did is string {
  return typeof did === "string" && DID_KEY_ED25519.test(did);
}

export function ownerResourcePrefix(rootDid: string): string {
  return `tinycloud:link:${rootDid}/`;
}

export function rootAttenuation(rootDid: string): RootAttenuation {
  const abilities: Record<string, Array<Record<string, never>>> = {};
  for (const ability of ROOT_ABILITIES) abilities[ability] = [{}];
  return { [`${ownerResourcePrefix(rootDid)}*`]: abilities };
}

export function reCapStatement(attenuation: RootAttenuation): string {
  let index = 0;
  let lines = "";
  for (const resource of Object.keys(attenuation).sort()) {
    const namespaces: Record<string, string[]> = {};
    for (const ability of Object.keys(attenuation[resource]).sort()) {
      const slash = ability.indexOf("/");
      const ns = ability.slice(0, slash);
      (namespaces[ns] ??= []).push(ability.slice(slash + 1));
    }
    for (const namespace of Object.keys(namespaces).sort()) {
      lines += ` (${++index}) '${namespace}': ${namespaces[namespace].map((name) => `'${name}'`).join(", ")} for '${resource}'.`;
    }
  }
  return `${RECAP_STATEMENT}${lines}`;
}

export function isoSeconds(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.000Z$/, "Z");
}

export function clampDelegationDays(value: unknown): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_DELEGATION_DAYS;
  return Math.min(MAX_DELEGATION_DAYS, Math.max(1, Math.floor(n)));
}

export function composeRootDelegation({
  rootDid,
  nodeDid,
  nonce,
  issuedAtMs,
  expiresAtMs,
  tosVersion,
  tosUri,
  sdHash,
}: {
  rootDid: string;
  nodeDid: string;
  nonce: string;
  issuedAtMs: number;
  expiresAtMs: number;
  tosVersion: string;
  tosUri: string;
  sdHash?: string;
}): { message: string; payload: RootDelegationPayload; attenuation: RootAttenuation } {
  const iss = canonicalRootDid(rootDid);
  if (!iss) throw new TypeError("root DID must be did:pkh:eip155:1:<address>");
  if (!isNodeDid(nodeDid)) throw new TypeError("node DID must be an Ed25519 did:key");
  if (!/^[A-Za-z0-9]{8,}$/.test(nonce)) throw new TypeError("nonce must be at least 8 alphanumeric characters");
  const address = iss.slice("did:pkh:eip155:1:".length);
  const attenuation = rootAttenuation(iss);
  const recap = `urn:recap:${toBase64Url(new TextEncoder().encode(JSON.stringify({ att: attenuation, prf: [] })))}`;
  const resources = [tosUri, ...(sdHash ? [`${SD_HASH_RESOURCE_PREFIX}${sdHash}`] : []), recap];
  const statement =
    `Accept the tinycloud.link Terms of Service (version ${tosVersion}) and let my node (node code ${nodeCode(nodeDid)}) manage my tinycloud.link domain and tunnel for me. ` +
    reCapStatement(attenuation);
  const iat = isoSeconds(issuedAtMs);
  const exp = isoSeconds(expiresAtMs);
  const message = [
    `${LINK_DOMAIN} wants you to sign in with your Ethereum account:`,
    address,
    "",
    statement,
    "",
    `URI: ${nodeDid}`,
    "Version: 1",
    "Chain ID: 1",
    `Nonce: ${nonce}`,
    `Issued At: ${iat}`,
    `Expiration Time: ${exp}`,
    "Resources:",
    ...resources.map((resource) => `- ${resource}`),
  ].join("\n");
  const payload: RootDelegationPayload = {
    aud: nodeDid,
    domain: LINK_DOMAIN,
    exp,
    iat,
    iss,
    nonce,
    resources,
    statement,
    version: 1,
  };
  return { message, payload, attenuation };
}

export function encodeDagCbor(value: unknown): Uint8Array {
  const output: number[] = [];
  const head = (major: number, argument: number) => {
    if (argument < 24) output.push((major << 5) | argument);
    else if (argument < 256) output.push((major << 5) | 24, argument);
    else if (argument < 65536) output.push((major << 5) | 25, argument >> 8, argument & 255);
    else {
      output.push(
        (major << 5) | 26,
        (argument >>> 24) & 255,
        (argument >>> 16) & 255,
        (argument >>> 8) & 255,
        argument & 255
      );
    }
  };
  const write = (item: unknown) => {
    if (typeof item === "number" && Number.isSafeInteger(item) && item >= 0 && item < 4294967296) {
      head(0, item);
    } else if (typeof item === "string") {
      const encoded = new TextEncoder().encode(item);
      head(3, encoded.length);
      for (const byte of encoded) output.push(byte);
    } else if (item instanceof Uint8Array) {
      head(2, item.length);
      for (const byte of item) output.push(byte);
    } else if (Array.isArray(item)) {
      head(4, item.length);
      item.forEach(write);
    } else if (typeof item === "object" && item !== null) {
      const entries = Object.entries(item as Record<string, unknown>).map(
        ([key, entry]) => [new TextEncoder().encode(key), entry] as const
      );
      entries.sort(([left], [right]) => left.length - right.length || compareBytes(left, right));
      head(5, entries.length);
      for (const [key, entry] of entries) {
        head(3, key.length);
        for (const byte of key) output.push(byte);
        write(entry);
      }
    } else {
      throw new TypeError("value is not encodable as a CACAO field");
    }
  };
  write(value);
  return Uint8Array.from(output);
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  for (let index = 0; index < left.length; index++) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return 0;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = String(hex || "").replace(/^0x/, "");
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(clean)) throw new TypeError("invalid hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function encodeCacao(payload: RootDelegationPayload, signatureHex: string): Uint8Array {
  const signature = hexToBytes(signatureHex);
  if (signature.length !== 65) throw new TypeError("signature must be 65 bytes");
  return encodeDagCbor({ h: { t: "eip4361" }, p: payload, s: { t: "eip191", s: signature } });
}

export function cacaoCid(bytes: Uint8Array): string {
  return CID.createV1(0x55, createDigest(0x1e, blake3(bytes))).toString();
}

export async function verifyRootSignature({
  rootDid,
  message,
  signatureHex,
}: {
  rootDid: string;
  message: string;
  signatureHex: string;
}): Promise<boolean> {
  const iss = canonicalRootDid(rootDid);
  if (!iss || !/^0x[0-9a-fA-F]{130}$/.test(String(signatureHex || ""))) return false;
  try {
    return await verifyMessage({
      address: iss.slice("did:pkh:eip155:1:".length) as `0x${string}`,
      message,
      signature: signatureHex as `0x${string}`,
    });
  } catch {
    return false;
  }
}

export function attenuationCovers(
  attenuation: RootAttenuation | null | undefined,
  resource: string,
  ability: string
): boolean {
  for (const [key, abilities] of Object.entries(attenuation || {})) {
    const matches = key.endsWith("/*")
      ? resource.startsWith(key.slice(0, -1)) && resource.length > key.length - 1
      : resource === key;
    if (matches && abilities && Object.prototype.hasOwnProperty.call(abilities, ability)) return true;
  }
  return false;
}
