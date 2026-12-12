// Operator moderation routes (/api/admin/*), authorised by ADMIN_TOKEN (>= 32 characters).

import { normaliseEmail } from "@tinycloud/sdk-core/held-credentials";
import { ApiError } from "./api-error.js";
import type { DnsProvider } from "./dns/provider.js";
import { NAME_LIMITS, fqdnForName } from "./names.js";
import { disconnectNodeTunnels, disconnectTunnel } from "./names-api.js";
import { canonicalRootDid, isNodeDid } from "./root-delegation.js";
import type { Env } from "./types.js";

async function digest(text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

export async function bearerMatches(request: Request, configured: string): Promise<boolean> {
  if (typeof configured !== "string" || configured.length === 0) return false;
  const header = request.headers.get("Authorization") || "";
  const presented = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  const [a, b] = await Promise.all([digest(presented), digest(configured)]);
  let diff = presented.length === 0 ? 1 : 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function assertAdmin(request: Request, env: Env): Promise<void> {
  const configured = typeof env.ADMIN_TOKEN === "string" ? env.ADMIN_TOKEN : "";
  if (configured.length < 32) {
    throw new ApiError(503, "admin_unconfigured", "ADMIN_TOKEN is not configured on this Worker.");
  }
  if (!(await bearerMatches(request, configured))) {
    throw new ApiError(401, "unauthorized", "Admin token required.");
  }
}

type BanTarget = { kind: "email"; value: string } | { kind: "did"; value: string };

function banTarget(body: Record<string, unknown>): BanTarget {
  if (typeof body?.email === "string" && body.email) {
    const email = normaliseEmail(body.email);
    if (!email) throw new ApiError(400, "invalid_email", "Not a valid email address.");
    return { kind: "email", value: email };
  }
  if (typeof body?.did === "string" && body.did) {
    const root = canonicalRootDid(body.did);
    if (root) return { kind: "did", value: root };
    if (isNodeDid(body.did)) return { kind: "did", value: body.did };
    throw new ApiError(400, "invalid_did", "Use a did:pkh:eip155:1 account or an Ed25519 did:key node.");
  }
  throw new ApiError(400, "invalid_request", "Send { email } or { did }.");
}

async function emailsOfAccount(db: D1Database, rootDid: string): Promise<string[]> {
  const { results } = await db
    .prepare("SELECT email FROM accounts WHERE root_did = ? UNION SELECT email FROM account_emails WHERE root_did = ?")
    .bind(rootDid, rootDid)
    .all<{ email: string }>();
  return (results || []).map((r) => r.email).filter(Boolean);
}

async function accountsOfEmails(db: D1Database, emails: string[]): Promise<string[]> {
  const roots = new Set<string>();
  for (const email of emails) {
    const { results } = await db
      .prepare("SELECT root_did FROM accounts WHERE email = ? UNION SELECT root_did FROM account_emails WHERE email = ?")
      .bind(email, email)
      .all<{ root_did: string }>();
    for (const r of results || []) roots.add(r.root_did);
  }
  return [...roots];
}

async function accountBanned(db: D1Database, rootDid: string): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT (SELECT COUNT(*) FROM banned_dids WHERE did = ?)
            + (SELECT COUNT(*) FROM banned_emails WHERE email IN (
                 SELECT email FROM accounts WHERE root_did = ? UNION SELECT email FROM account_emails WHERE root_did = ?)) AS n`
    )
    .bind(rootDid, rootDid, rootDid)
    .first<{ n: number }>();
  return Number(row?.n || 0) > 0;
}

async function setAccountsStatus(
  db: D1Database,
  { roots, from, to, nowIso }: { roots: string[]; from: string; to: string; nowIso: string }
): Promise<string[]> {
  const changed: string[] = [];
  for (const root of roots) {
    const updated = await db
      .prepare("UPDATE accounts SET status = ?, updated_at = ? WHERE root_did = ? AND status = ? RETURNING root_did")
      .bind(to, nowIso, root, from)
      .first<{ root_did: string }>();
    if (updated) changed.push(root);
  }
  return changed;
}

export async function banAction(
  env: Env,
  dnsProvider: DnsProvider,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const target = banTarget(body);
  const nowIso = new Date(nowMs).toISOString();
  const reason = typeof body.reason === "string" ? body.reason.slice(0, 500) : null;
  const isRoot = target.kind === "did" && target.value.startsWith("did:pkh:");
  const nodeDid = target.kind === "did" && isNodeDid(target.value) ? target.value : null;

  let emails: string[] = [];
  const alsoBannedEmails: string[] = [];
  if (target.kind === "email") {
    await db
      .prepare("INSERT OR IGNORE INTO banned_emails (email, reason, created_at) VALUES (?, ?, ?)")
      .bind(target.value, reason, nowIso)
      .run();
    emails = [target.value];
  } else {
    await db
      .prepare("INSERT OR IGNORE INTO banned_dids (did, reason, created_at) VALUES (?, ?, ?)")
      .bind(target.value, reason, nowIso)
      .run();
    if (isRoot) {
      emails = await emailsOfAccount(db, target.value);
      for (const email of emails) {
        const added = await db
          .prepare("INSERT INTO banned_emails (email, reason, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING RETURNING email")
          .bind(email, `account ban: ${target.value}`, nowIso)
          .first<{ email: string }>();
        if (added) {
          await db
            .prepare("INSERT INTO ban_cascades (email, source_did, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING")
            .bind(email, target.value, nowIso)
            .run();
        }
        alsoBannedEmails.push(email);
      }
    }
  }

  const roots = new Set(await accountsOfEmails(db, emails));
  if (isRoot) roots.add(target.value);
  const accounts = [...roots];
  const suspendedAccounts = await setAccountsStatus(db, { roots: accounts, from: "active", to: "suspended", nowIso });

  const suspendedNames: string[] = [];
  for (const root of accounts) {
    const { results } = await db
      .prepare("UPDATE link_names SET status = 'suspended', updated_at = ? WHERE root_did = ? AND status = 'active' RETURNING name")
      .bind(nowIso, root)
      .all<{ name: string }>();
    for (const row of results || []) suspendedNames.push(row.name);
  }
  if (nodeDid) {
    const { results } = await db
      .prepare("UPDATE link_names SET status = 'suspended', updated_at = ? WHERE node_did = ? AND status = 'active' RETURNING name")
      .bind(nowIso, nodeDid)
      .all<{ name: string }>();
    for (const row of results || []) {
      if (!suspendedNames.includes(row.name)) suspendedNames.push(row.name);
    }
  }

  for (const name of suspendedNames) {
    await dnsProvider.deleteAddressRecords(fqdnForName(name));
    await disconnectTunnel(env, name, 4403, "account suspended");
  }
  if (nodeDid) {
    await disconnectNodeTunnels(env, nodeDid, 4403, "node suspended");
  }

  return {
    ok: true,
    banned: target,
    alsoBannedEmails,
    accounts: accounts.length,
    suspendedAccounts,
    suspendedNames,
  };
}

export async function unbanAction(
  env: Env,
  dnsProvider: DnsProvider,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const target = banTarget(body);
  const nowIso = new Date(nowMs).toISOString();
  const isRoot = target.kind === "did" && target.value.startsWith("did:pkh:");

  let emails: string[] = [];
  const alsoUnbannedEmails: string[] = [];
  if (target.kind === "email") {
    await db.batch([
      db.prepare("DELETE FROM banned_emails WHERE email = ?").bind(target.value),
      db.prepare("DELETE FROM ban_cascades WHERE email = ?").bind(target.value),
    ]);
    emails = [target.value];
  } else {
    await db.prepare("DELETE FROM banned_dids WHERE did = ?").bind(target.value).run();
    if (isRoot) {
      const { results } = await db
        .prepare("DELETE FROM ban_cascades WHERE source_did = ? RETURNING email")
        .bind(target.value)
        .all<{ email: string }>();
      for (const { email } of results || []) {
        await db.prepare("DELETE FROM banned_emails WHERE email = ?").bind(email).run();
        alsoUnbannedEmails.push(email);
      }
      emails = await emailsOfAccount(db, target.value);
    }
  }

  const roots = new Set(await accountsOfEmails(db, [...emails, ...alsoUnbannedEmails]));
  if (isRoot) roots.add(target.value);

  const restoredAccounts: string[] = [];
  const restoredNames: string[] = [];

  for (const root of roots) {
    if (await accountBanned(db, root)) continue;
    restoredAccounts.push(...(await setAccountsStatus(db, { roots: [root], from: "suspended", to: "active", nowIso })));
    const { results } = await db
      .prepare(
        `UPDATE link_names SET status = 'active', updated_at = ?
          WHERE root_did = ? AND status = 'suspended'
            AND NOT EXISTS (SELECT 1 FROM name_takedowns WHERE name = link_names.name)
         RETURNING name, lan_ips_json`
      )
      .bind(nowIso, root)
      .all<{ name: string; lan_ips_json: string }>();
    for (const row of results || []) {
      await dnsProvider.upsertAddressRecords(fqdnForName(row.name), JSON.parse(row.lan_ips_json) as string[]);
      restoredNames.push(row.name);
    }
  }

  if (target.kind === "did" && isNodeDid(target.value)) {
    const { results } = await db
      .prepare(
        `SELECT name, root_did, lan_ips_json FROM link_names
          WHERE node_did = ? AND status = 'suspended'
            AND NOT EXISTS (SELECT 1 FROM name_takedowns WHERE name = link_names.name)`
      )
      .bind(target.value)
      .all<{ name: string; root_did: string; lan_ips_json: string }>();
    for (const row of results || []) {
      if (await accountBanned(db, row.root_did)) continue;
      await db
        .prepare("UPDATE link_names SET status = 'active', updated_at = ? WHERE name = ? AND status = 'suspended'")
        .bind(nowIso, row.name)
        .run();
      await dnsProvider.upsertAddressRecords(fqdnForName(row.name), JSON.parse(row.lan_ips_json) as string[]);
      if (!restoredNames.includes(row.name)) restoredNames.push(row.name);
    }
  }

  return { ok: true, unbanned: target, alsoUnbannedEmails, restoredAccounts, restoredNames };
}

export async function revokeDelegations(
  db: D1Database,
  { cid, nodeDid, rootDid }: { cid?: string; nodeDid?: string; rootDid?: string },
  nowMs = Date.now()
): Promise<{ cids: string[]; nodeDids: string[] }> {
  const nowIso = new Date(nowMs).toISOString();
  const [column, value] = cid
    ? ["cid", cid]
    : nodeDid
      ? ["node_did", nodeDid]
      : ["root_did", rootDid as string];
  const { results } = await db
    .prepare(`UPDATE node_delegations SET revoked_at = ? WHERE ${column} = ? AND revoked_at IS NULL RETURNING cid, node_did`)
    .bind(nowIso, value)
    .all<{ cid: string; node_did: string }>();
  const rows = results || [];
  const nodeDids = [...new Set(rows.map((r) => r.node_did))];
  for (const node of nodeDids) {
    await db.prepare("DELETE FROM api_nonces WHERE node_did = ?").bind(node).run();
  }
  return { cids: rows.map((r) => r.cid), nodeDids };
}

export async function revokeAction(env: Env, body: Record<string, unknown>, nowMs = Date.now()) {
  const db = env.DB;
  let target: { cid: string } | { rootDid: string } | { nodeDid: string };
  if (typeof body?.cid === "string" && body.cid) {
    target = { cid: body.cid };
  } else if (typeof body?.did === "string" && body.did) {
    const root = canonicalRootDid(body.did);
    if (root) target = { rootDid: root };
    else if (isNodeDid(body.did)) target = { nodeDid: body.did };
    else throw new ApiError(400, "invalid_did", "Use a did:pkh:eip155:1 account or an Ed25519 did:key node.");
  } else {
    throw new ApiError(400, "invalid_request", "Send { did } or { cid }.");
  }

  const { cids, nodeDids } = await revokeDelegations(db, target, nowMs);
  for (const nodeDid of nodeDids) {
    await disconnectNodeTunnels(env, nodeDid, 4403, "delegation revoked");
  }
  if ("rootDid" in target) {
    const { results } = await db
      .prepare("SELECT name FROM link_names WHERE root_did = ?")
      .bind(target.rootDid)
      .all<{ name: string }>();
    for (const row of results || []) {
      await disconnectTunnel(env, row.name, 4403, "delegation revoked");
    }
  }

  return { ok: true, target, revoked: cids };
}

export async function planAction(env: Env, body: Record<string, unknown>, nowMs = Date.now()) {
  const rootDid = canonicalRootDid(body?.did);
  if (!rootDid) throw new ApiError(400, "invalid_did", "Send { did: <did:pkh:eip155:1 account>, plan }.");
  const plan = body?.plan;
  if (plan !== "free" && plan !== "paid") {
    throw new ApiError(400, "invalid_plan", 'plan must be "free" or "paid".');
  }
  const nowIso = new Date(nowMs).toISOString();
  await env.DB.prepare(
    "INSERT INTO account_plans (root_did, plan, updated_at) VALUES (?, ?, ?) ON CONFLICT(root_did) DO UPDATE SET plan = excluded.plan, updated_at = excluded.updated_at"
  )
    .bind(rootDid, plan, nowIso)
    .run();
  return { ok: true, rootDid, plan, nameLimit: NAME_LIMITS[plan] };
}

function nameFromBody(body: Record<string, unknown>): string {
  const name = typeof body?.name === "string" ? body.name.toLowerCase().trim() : "";
  if (!/^[a-z0-9-]{1,63}$/.test(name)) {
    throw new ApiError(400, "invalid_name", "Send { name } like mynode.");
  }
  return name;
}

export async function takedownAction(
  env: Env,
  dnsProvider: DnsProvider,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const name = nameFromBody(body);
  const nowIso = new Date(nowMs).toISOString();
  const reason = typeof body.reason === "string" ? body.reason.slice(0, 500) : null;
  const [updated] = await db.batch([
    db.prepare("UPDATE link_names SET status = 'removed', updated_at = ? WHERE name = ? RETURNING name").bind(nowIso, name),
    db
      .prepare(
        "INSERT INTO name_takedowns (name, reason, created_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at"
      )
      .bind(name, reason, nowIso),
  ]);
  if (!updated?.results?.length) {
    throw new ApiError(404, "not_found", `No name ${name}.`);
  }
  await dnsProvider.deleteAddressRecords(fqdnForName(name));
  await disconnectTunnel(env, name, 4403, "name removed");
  return { ok: true, name, status: "removed" };
}

export async function restoreAction(
  env: Env,
  dnsProvider: DnsProvider,
  body: Record<string, unknown>,
  nowMs = Date.now()
) {
  const db = env.DB;
  const name = nameFromBody(body);
  const nowIso = new Date(nowMs).toISOString();
  const row = await db
    .prepare("SELECT root_did, lan_ips_json, status FROM link_names WHERE name = ?")
    .bind(name)
    .first<{ root_did: string; lan_ips_json: string; status: string }>();
  if (!row) throw new ApiError(404, "not_found", `No name ${name}.`);
  if (row.status !== "removed") return { ok: true, name, status: row.status, changed: false };

  const status = (await accountBanned(db, row.root_did)) ? "suspended" : "active";
  await db.batch([
    db.prepare("UPDATE link_names SET status = ?, updated_at = ? WHERE name = ? AND status = 'removed'").bind(status, nowIso, name),
    db.prepare("DELETE FROM name_takedowns WHERE name = ?").bind(name),
  ]);
  if (status === "active") {
    await dnsProvider.upsertAddressRecords(fqdnForName(name), JSON.parse(row.lan_ips_json) as string[]);
  }
  return { ok: true, name, status, changed: true };
}

export async function nameInfoAction(env: Env, rawName: string) {
  const name = rawName.toLowerCase();
  const db = env.DB;
  const row = await db
    .prepare("SELECT name, root_did, node_did, lan_ips_json, status, created_at, updated_at FROM link_names WHERE name = ?")
    .bind(name)
    .first();
  if (!row) throw new ApiError(404, "not_found", `No name ${name}.`);
  const account = await db
    .prepare("SELECT email, tos_version, accepted_at, status FROM accounts WHERE root_did = ?")
    .bind((row as { root_did: string }).root_did)
    .first();
  const takedown = await db
    .prepare("SELECT reason, created_at FROM name_takedowns WHERE name = ?")
    .bind(name)
    .first();

  let tunnel: unknown = { connected: false };
  if (env.TUNNEL_ROOMS) {
    try {
      const id = env.TUNNEL_ROOMS.idFromName(name);
      const stub = env.TUNNEL_ROOMS.get(id);
      const res = await stub.fetch("https://tunnel-room.internal/__internal/status");
      if (res.ok) tunnel = await res.json();
    } catch {
      tunnel = { connected: false };
    }
  }

  return {
    name: row,
    account: account || null,
    takedown: takedown || null,
    tunnel,
  };
}
