// OpenKey and OpenCredentials steps for https://tinycloud.link/start.
// Built by scripts/build-start.mjs into public/start/openkey.js and served via env.ASSETS.

import { ed25519 } from "@noble/curves/ed25519";
import { OpenKey, OpenKeyProvider } from "@openkey/sdk";
import { didKeyFromEd25519PublicKey, toBase64Url } from "@tinycloud/share-envelope";
import { parseIssuerSet, toChecksumAddress } from "@tinycloud/sdk-core/held-credentials";
import { resolveOwnerHosts } from "@tinycloud/sdk-core";
import { TinyCloudWeb, composeManifestRequest, validateManifest } from "@tinycloud/web-sdk";
import {
  completeEmailProof,
  createAccountHolderSigner,
  createEd25519HolderSigner,
  listHeldEmailCredentials,
  requestEmailProofCode,
  storeHeldCredential,
} from "@tinycloud/web-sdk/credentials";
import { emailBindingBytes } from "./onboarding-binding.js";

const OPENKEY_HOST = "https://openkey.so";
const TINYCLOUD_HOST = "https://node.tinycloud.xyz";
const APP_NAME = "tinycloud.link";
const HELD_PROFILE = "tinycloud.email-held/v1";
const WITNESS_ORIGIN = "https://witness.credentials.org";

export interface OpenKeySession {
  openkey: OpenKey;
  auth: Awaited<ReturnType<OpenKey["connect"]>>;
  address: string;
  accountDid: string;
}

function credentialStoreManifest(address: string) {
  return validateManifest({
    manifest_version: 1,
    app_id: "link.tinycloud.start",
    name: "tinycloud.link",
    description: "Find your saved email proof, or save a new one, so you only prove your email once.",
    space: "credentials",
    prefix: "",
    defaults: false,
    includePublicSpace: false,
    permissions: [
      {
        service: "tinycloud.kv",
        space: "credentials",
        path: `v1/held/${String(address).toLowerCase()}/`,
        skipPrefix: true,
        actions: ["get", "list", "put"],
        description: "Find and save your email proof.",
      },
    ],
  });
}

function heldIssuerPolicy(pinnedIssuers: Array<Record<string, unknown>>) {
  const issuers = (pinnedIssuers || []).map((e) => ({
    ...e,
    issuerDid: String(e.issuerDid || ""),
    kid: String(e.kid || ""),
    retiredAt: (e.retiredAt as string | null | undefined) ?? null,
    notAfter: (e.notAfter as string | null | undefined) ?? null,
  }));
  const issuerSet = parseIssuerSet(
    { format: "tinycloud.credentials-issuers/v1", version: 1, issuers },
    { didMethods: { issuer: ["web"] } }
  );
  return {
    issuerSet,
    acceptedIssuers: issuers.map((e) => ({
      issuerDid: e.issuerDid,
      kid: e.kid,
    })),
    didMethods: { issuer: ["web" as const] },
  };
}

async function credentialsSpaceRegistered(accountDid: string): Promise<boolean> {
  try {
    const verdict = await resolveOwnerHosts(accountDid);
    if (verdict?.status !== "registered" || !Array.isArray(verdict.record?.spaces)) return false;
    const target = `tinycloud:${String(accountDid).replace(/^did:/, "")}:credentials`.toLowerCase();
    return verdict.record.spaces.some((entry) => String(entry?.space || "").toLowerCase() === target);
  } catch {
    return false;
  }
}

async function witnessOffersHeldProfile(): Promise<boolean> {
  try {
    const res = await fetch(`${WITNESS_ORIGIN}/v1/credential-types`, { headers: { Accept: "application/json" } });
    if (!res.ok) return false;
    const body = (await res.json()) as { profiles?: Array<{ profile?: string; enabled?: boolean }> };
    return Array.isArray(body?.profiles) && body.profiles.some((p) => p?.profile === HELD_PROFILE && p.enabled === true);
  } catch {
    return false;
  }
}

function isNodeNotFoundError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: string; name?: string; message?: string };
  if (e.code === "node_not_found" || e.name === "NodeNotFoundError") return true;
  return typeof e.message === "string" && e.message.includes("No usable TinyCloud host is registered");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = String(hex || "").replace(/^0x/, "");
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(clean)) throw new Error("OpenKey returned an invalid signature.");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function connectOpenKey(): Promise<OpenKeySession> {
  const openkey = new OpenKey({ host: OPENKEY_HOST, appName: APP_NAME, mode: "iframe" });
  const auth = await openkey.connect();
  const address = toChecksumAddress(auth.address);
  return { openkey, auth, address, accountDid: `did:pkh:eip155:1:${address}` };
}

async function signWithOpenKey(session: OpenKeySession, message: string, reason: string): Promise<string> {
  const signed = await session.openkey.signMessage({
    message,
    keyId: session.auth.keyId,
    presentation: { protocolVersion: 1, displayName: APP_NAME, reason },
  } as Parameters<OpenKey["signMessage"]>[0]);
  return signed.signature;
}

function accountHolder(session: OpenKeySession) {
  return createAccountHolderSigner(session.accountDid, async (bytes: Uint8Array) => {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return hexToBytes(await signWithOpenKey(session, text, "Bind this email to your account"));
  });
}

function oneTimeHolder() {
  const secret = ed25519.utils.randomSecretKey();
  const did = didKeyFromEd25519PublicKey(ed25519.getPublicKey(secret));
  return { did, secret, signer: createEd25519HolderSigner(did, async (bytes) => ed25519.sign(bytes, secret)) };
}

export async function requestEmailCode(session: OpenKeySession, email: string) {
  try {
    const pending = await requestEmailProofCode({
      address: email,
      holder: accountHolder(session),
      profile: HELD_PROFILE,
      allowHeldProfile: true,
    });
    return { kind: "held" as const, pending };
  } catch (err: unknown) {
    if ((err as { code?: string })?.code !== "PROFILE_UNAVAILABLE") throw err;
  }
  const holder = oneTimeHolder();
  const pending = await requestEmailProofCode({ address: email, holder: holder.signer });
  return { kind: "direct" as const, pending, holder };
}

export async function completeEmailCode(
  session: OpenKeySession,
  request:
    | { kind: "held"; pending: Parameters<typeof completeEmailProof>[0]["pending"] }
    | {
        kind: "direct";
        pending: Parameters<typeof completeEmailProof>[0]["pending"];
        holder: ReturnType<typeof oneTimeHolder>;
      },
  code: string
) {
  if (request.kind === "held") {
    const result = await completeEmailProof({
      pending: request.pending,
      code,
      holder: accountHolder(session),
      allowHeldProfile: true,
    });
    const sdJwt = result?.envelope?.credential;
    if (typeof sdJwt !== "string" || !sdJwt) throw new Error("The email proof did not return a credential.");
    return { sdJwt };
  }
  const { holder } = request;
  const result = await completeEmailProof({ pending: request.pending, code, holder: holder.signer });
  const envelope = result?.envelope;
  if (typeof envelope?.credential !== "string" || !envelope.credential) {
    throw new Error("The email proof did not return a credential.");
  }
  const bytes = emailBindingBytes({
    rootDid: session.accountDid,
    credentialId: envelope.credentialId,
    holderDid: holder.did,
  });
  const signature = toBase64Url(ed25519.sign(bytes, holder.secret));
  return { emailProof: { envelope, signature } };
}

export async function openCredentialStore(session: OpenKeySession, pinnedIssuers: Array<Record<string, unknown>>) {
  const [registered, heldOffered] = await Promise.all([
    credentialsSpaceRegistered(session.accountDid),
    witnessOffersHeldProfile(),
  ]);
  if (!registered || !heldOffered) return null;
  const manifest = credentialStoreManifest(session.address);
  const capabilityRequest = composeManifestRequest([manifest], { includeAccountRegistryPermissions: false });
  const tcw = await TinyCloudWeb.create({
    provider: new OpenKeyProvider(session.openkey, session.auth),
    tinycloudHosts: [TINYCLOUD_HOST],
    spacePrefix: "credentials",
    autoDiscoverLocalNode: false,
    manifest,
    capabilityRequest,
    includeAccountRegistryPermissions: false,
    autoCreateSpace: false,
    autoBootstrapAccount: false,
    persistSession: false,
  });
  try {
    await tcw.signIn();
  } catch (err) {
    if (isNodeNotFoundError(err)) return null;
    throw err;
  }
  return { kv: tcw.kv, policy: heldIssuerPolicy(pinnedIssuers) };
}

export async function findSavedEmail(
  session: OpenKeySession,
  store: { kv: TinyCloudWeb["kv"]; policy: ReturnType<typeof heldIssuerPolicy> }
) {
  try {
    const matches = await listHeldEmailCredentials({ ...store.policy, kv: store.kv, ownerDid: session.accountDid });
    const match = matches.find(
      (m: { record?: { credential?: unknown } }) => typeof m?.record?.credential === "string" && m.record.credential
    );
    return match ? { email: match.email, sdJwt: match.record.credential } : null;
  } catch (err: unknown) {
    console.warn("[tinycloud.link start] reading saved email proofs failed:", (err as { code?: string })?.code || err);
    return null;
  }
}

export async function saveEmailProof(
  session: OpenKeySession,
  store: { kv: TinyCloudWeb["kv"]; policy: ReturnType<typeof heldIssuerPolicy> },
  sdJwt: string
): Promise<boolean> {
  try {
    await storeHeldCredential({ ...store.policy, kv: store.kv, ownerDid: session.accountDid, sdJwt });
    return true;
  } catch (err: unknown) {
    console.warn("[tinycloud.link start] saving the email proof failed:", (err as { code?: string })?.code || err);
    return false;
  }
}

export async function signDelegation(session: OpenKeySession, message: string): Promise<string> {
  return signWithOpenKey(session, message, "Accept the terms and let your node manage tinycloud.link for you");
}
