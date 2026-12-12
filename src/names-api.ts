// Name claims, LAN DNS updates, cert issuance, and TunnelRoom disconnect coordination.

import type { AcmeIssuer } from "./acme.js";
import { ApiError, notPermitted } from "./api-error.js";
import type { DnsProvider } from "./dns/provider.js";
import type { VerifiedInvocation } from "./invocation.js";
import {
  DEFAULT_NAME_RELEASE_COOLDOWN_MS,
  NAME_LIMITS,
  NameError,
  assertCsrMatchesDomain,
  fqdnForName,
  isGeneratedNameLabel,
  validateLanIps,
  validateNameLabel,
} from "./names.js";
import type { Env } from "./types.js";

const DAY_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_CERT_RATE_LIMIT_PER_DAY = 5;
export const DEFAULT_NAME_UPDATE_RATE_LIMIT_PER_DAY = 30;

export interface LinkNameRow {
  name: string;
  root_did: string;
  node_did: string;
  lan_ips_json: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export async function disconnectTunnel(
  env: Env,
  name: string,
  code = 4403,
  reason = "connection closed"
): Promise<void> {
  if (!env.TUNNEL_ROOMS) return;
  try {
    const id = env.TUNNEL_ROOMS.idFromName(name);
    const stub = env.TUNNEL_ROOMS.get(id);
    await stub.fetch("https://tunnel-room.internal/__internal/disconnect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, reason }),
    });
  } catch {
    // Ignore DO disconnect errors when room is inactive
  }
}

export async function disconnectNodeTunnels(
  env: Env,
  nodeDid: string,
  code = 4403,
  reason = "delegation revoked"
): Promise<void> {
  const { results } = await env.DB.prepare("SELECT name FROM link_names WHERE node_did = ?")
    .bind(nodeDid)
    .all<{ name: string }>();
  for (const row of results || []) {
    await disconnectTunnel(env, row.name, code, reason);
  }
}

export async function accountPlan(db: D1Database, rootDid: string): Promise<"free" | "paid"> {
  const row = await db
    .prepare("SELECT plan FROM account_plans WHERE root_did = ?")
    .bind(rootDid)
    .first<{ plan: string }>();
  return row?.plan === "paid" ? "paid" : "free";
}

function releaseCooldownMs(env: Env): number {
  if (env.NAME_RELEASE_COOLDOWN_MS !== undefined) {
    const parsed = Number(env.NAME_RELEASE_COOLDOWN_MS);
    if (Number.isFinite(parsed) && parsed >= 0) return parsed;
  }
  return DEFAULT_NAME_RELEASE_COOLDOWN_MS;
}

async function countRecentRateEvents(
  db: D1Database,
  kind: string,
  key: string,
  windowMs: number,
  nowMs: number
): Promise<number> {
  const cutoffIso = new Date(nowMs - windowMs).toISOString();
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM rate_events WHERE kind = ? AND key = ? AND created_at > ?")
    .bind(kind, key, cutoffIso)
    .first<{ n: number }>();
  return Number(row?.n || 0);
}

async function recordRateEvent(
  db: D1Database,
  kind: string,
  key: string,
  nowMs: number
): Promise<void> {
  await db
    .prepare("INSERT INTO rate_events (kind, key, created_at) VALUES (?, ?, ?)")
    .bind(kind, key, new Date(nowMs).toISOString())
    .run();
}

export async function getName(env: Env, rawName: string): Promise<Response> {
  const name = rawName.toLowerCase();
  const row = await env.DB.prepare(
    "SELECT name, node_did, lan_ips_json, status, updated_at FROM link_names WHERE name = ?"
  )
    .bind(name)
    .first<Pick<LinkNameRow, "name" | "node_did" | "lan_ips_json" | "status" | "updated_at">>();

  if (!row || row.status !== "active") {
    return new Response(JSON.stringify({ error: "name not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*" },
    });
  }

  return new Response(
    JSON.stringify({
      name: row.name,
      subject: row.node_did,
      lanIps: JSON.parse(row.lan_ips_json) as string[],
      updatedAt: row.updated_at,
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*" },
    }
  );
}

export async function putName(
  env: Env,
  dnsProvider: DnsProvider,
  inv: VerifiedInvocation,
  rawName: string,
  body: Record<string, unknown>,
  nowMs = Date.now()
): Promise<{
  statusCode: number;
  body: { name: string; subject: string; ownerDid: string; lanIps: string[]; status: "created" | "updated" };
}> {
  let name: string;
  let lanIps: string[];
  try {
    name = validateNameLabel(rawName);
    if (body.name !== undefined && String(body.name).toLowerCase() !== name) {
      throw new ApiError(400, "invalid_request", "body.name must match URL name");
    }
    lanIps = validateLanIps(body.lanIps);
  } catch (err) {
    if (err instanceof NameError) {
      throw new ApiError(400, "invalid_request", err.message);
    }
    throw err;
  }

  const db = env.DB;
  const existing = await db
    .prepare("SELECT name, root_did, node_did, lan_ips_json, status, created_at, updated_at FROM link_names WHERE name = ?")
    .bind(name)
    .first<LinkNameRow>();

  if (!existing && env.GENERATED_NAMES_ONLY === "true" && !isGeneratedNameLabel(name)) {
    throw new ApiError(400, "invalid_name", "only generated names (tc-<12 base32 chars>) are accepted");
  }

  if (existing) {
    if (existing.root_did !== inv.rootDid) {
      throw new ApiError(409, "name_conflict", "name already claimed by a different owner");
    }
    if (existing.status === "removed") {
      throw new ApiError(403, "name_unavailable", `${name} cannot be updated. Claim another name.`);
    }
    if (existing.status === "suspended") {
      throw notPermitted();
    }
  } else {
    const cooldown = await db
      .prepare("SELECT previous_root_did, cooldown_until FROM released_names WHERE name = ?")
      .bind(name)
      .first<{ previous_root_did: string; cooldown_until: string }>();
    if (
      cooldown &&
      Date.parse(cooldown.cooldown_until) > nowMs &&
      cooldown.previous_root_did !== inv.rootDid
    ) {
      throw new ApiError(409, "release_cooldown", "name is in release cooldown", {
        cooldownUntil: cooldown.cooldown_until,
      });
    }

    const plan = await accountPlan(db, inv.rootDid);
    const limit = NAME_LIMITS[plan];
    const activeCount = await db
      .prepare("SELECT COUNT(*) AS n FROM link_names WHERE root_did = ? AND status = 'active'")
      .bind(inv.rootDid)
      .first<{ n: number }>();
    if (Number(activeCount?.n || 0) >= limit) {
      throw new ApiError(
        403,
        "name_limit_reached",
        `This ${plan} account already has the maximum ${limit} active names.`,
        { plan, limit }
      );
    }
  }

  const recentUpdates = await countRecentRateEvents(db, "name_update", name, DAY_MS, nowMs);
  if (recentUpdates >= DEFAULT_NAME_UPDATE_RATE_LIMIT_PER_DAY) {
    throw new ApiError(429, "rate_limited", "name update rate limit exceeded for this name");
  }

  const nowIso = new Date(nowMs).toISOString();
  const lanIpsJson = JSON.stringify(lanIps);

  if (existing) {
    await db
      .prepare(
        "UPDATE link_names SET node_did = ?, lan_ips_json = ?, status = 'active', updated_at = ? WHERE name = ? AND root_did = ?"
      )
      .bind(inv.nodeDid, lanIpsJson, nowIso, name, inv.rootDid)
      .run();
    if (existing.node_did !== inv.nodeDid) {
      await disconnectTunnel(env, name, 4403, "node key updated");
    }
  } else {
    const plan = await accountPlan(db, inv.rootDid);
    const limit = NAME_LIMITS[plan];
    const inserted = await db
      .prepare(
        `INSERT INTO link_names (name, root_did, node_did, lan_ips_json, status, created_at, updated_at)
         SELECT ?, ?, ?, ?, 'active', ?, ?
          WHERE (SELECT COUNT(*) FROM link_names WHERE root_did = ? AND status = 'active') < ?
         ON CONFLICT(name) DO NOTHING
         RETURNING name`
      )
      .bind(name, inv.rootDid, inv.nodeDid, lanIpsJson, nowIso, nowIso, inv.rootDid, limit)
      .first<{ name: string }>();
    if (!inserted) {
      const raced = await db
        .prepare("SELECT root_did FROM link_names WHERE name = ?")
        .bind(name)
        .first<{ root_did: string }>();
      if (raced && raced.root_did !== inv.rootDid) {
        throw new ApiError(409, "name_conflict", "name already claimed by a different owner");
      }
      throw new ApiError(
        403,
        "name_limit_reached",
        `This ${plan} account already has the maximum ${limit} active names.`,
        { plan, limit }
      );
    }
  }

  await db.prepare("DELETE FROM released_names WHERE name = ?").bind(name).run();
  await dnsProvider.upsertAddressRecords(fqdnForName(name), lanIps);
  await recordRateEvent(db, "name_update", name, nowMs);

  return {
    statusCode: existing ? 200 : 201,
    body: {
      name,
      subject: inv.nodeDid,
      ownerDid: inv.rootDid,
      lanIps,
      status: existing ? "updated" : "created",
    },
  };
}

export async function deleteName(
  env: Env,
  dnsProvider: DnsProvider,
  inv: VerifiedInvocation,
  rawName: string,
  nowMs = Date.now()
): Promise<{ status: "deleted" }> {
  const name = rawName.toLowerCase();
  const db = env.DB;
  const existing = await db
    .prepare("SELECT name, root_did, status FROM link_names WHERE name = ?")
    .bind(name)
    .first<{ name: string; root_did: string; status: string }>();

  if (!existing) {
    throw new ApiError(404, "not_found", "name not found");
  }
  if (existing.root_did !== inv.rootDid) {
    throw new ApiError(403, "not_permitted", "owner does not own this name");
  }
  if (existing.status === "removed") {
    throw new ApiError(403, "name_unavailable", `${name} has been removed.`);
  }

  const deleted = await db
    .prepare("DELETE FROM link_names WHERE name = ? AND root_did = ? RETURNING name")
    .bind(name, inv.rootDid)
    .first<{ name: string }>();
  if (!deleted) {
    throw new ApiError(404, "not_found", "name not found");
  }

  const cooldownMs = releaseCooldownMs(env);
  if (cooldownMs > 0) {
    const releasedAt = new Date(nowMs).toISOString();
    const cooldownUntil = new Date(nowMs + cooldownMs).toISOString();
    await db
      .prepare(
        `INSERT INTO released_names (name, previous_root_did, released_at, cooldown_until)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(name) DO UPDATE SET
           previous_root_did = excluded.previous_root_did,
           released_at = excluded.released_at,
           cooldown_until = excluded.cooldown_until`
      )
      .bind(name, inv.rootDid, releasedAt, cooldownUntil)
      .run();
  }

  await dnsProvider.deleteAddressRecords(fqdnForName(name));
  await disconnectTunnel(env, name, 4404, "name deleted");

  return { status: "deleted" };
}

export async function issueNameCert(
  env: Env,
  acmeIssuer: AcmeIssuer,
  inv: VerifiedInvocation,
  rawName: string,
  body: Record<string, unknown>,
  nowMs = Date.now(),
  certRateLimitPerDay = DEFAULT_CERT_RATE_LIMIT_PER_DAY
): Promise<{ certChainPem: string; notAfter: string }> {
  let name: string;
  try {
    name = validateNameLabel(rawName);
  } catch (err) {
    if (err instanceof NameError) {
      throw new ApiError(400, "invalid_request", err.message);
    }
    throw err;
  }

  const csr = typeof body?.csr === "string" ? body.csr : "";
  if (!csr || !csr.includes("BEGIN CERTIFICATE REQUEST")) {
    throw new ApiError(400, "invalid_request", "csr must be a PEM-encoded PKCS#10 certificate request");
  }

  const db = env.DB;
  const existing = await db
    .prepare("SELECT name, root_did, status FROM link_names WHERE name = ?")
    .bind(name)
    .first<{ name: string; root_did: string; status: string }>();

  if (!existing) {
    throw new ApiError(404, "not_found", "name not found");
  }
  if (existing.root_did !== inv.rootDid) {
    throw new ApiError(403, "not_permitted", "owner does not own this name");
  }
  if (existing.status !== "active") {
    throw new ApiError(403, "name_unavailable", `${name} is not active.`);
  }

  const expectedDomain = fqdnForName(name);
  try {
    assertCsrMatchesDomain(csr, expectedDomain);
  } catch (err) {
    if (err instanceof NameError) {
      throw new ApiError(400, "invalid_csr", err.message);
    }
    throw err;
  }

  const recentCerts = await countRecentRateEvents(db, "cert", name, DAY_MS, nowMs);
  if (recentCerts >= certRateLimitPerDay) {
    throw new ApiError(429, "rate_limited", "certificate rate limit exceeded for this name");
  }

  await recordRateEvent(db, "cert", name, nowMs);
  return acmeIssuer.issueCertificate({ csrPem: csr, domain: expectedDomain });
}
