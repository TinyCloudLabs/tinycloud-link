// Cloudflare Worker entrypoint for tinycloud.link.
// Routes control-plane hostnames to the API/UI handlers and <label>.tinycloud.link
// hostnames directly to the TunnelRoom Durable Object (never falling through to ASSETS).

import { LETSENCRYPT_DIRECTORY_URL, WebCryptoAcmeIssuer } from "./acme.js";
import {
  assertAdmin,
  banAction,
  nameInfoAction,
  planAction,
  restoreAction,
  revokeAction,
  revokeDelegations,
  takedownAction,
  unbanAction,
} from "./admin-api.js";
import { ApiError, apiErrorResponse, apiJson } from "./api-error.js";
import { loadIssuerSet } from "./credentials.js";
import { CloudflareDnsProvider } from "./dns/cloudflare.js";
import type { DnsProvider } from "./dns/provider.js";
import { issueNonce, verifyInvocation } from "./invocation.js";
import { REMOTE_DOMAIN_SUFFIX } from "./names.js";
import { deleteName, disconnectNodeTunnels, getName, issueNameCert, putName } from "./names-api.js";
import {
  checkStartRequest,
  completeOnboarding,
  getDelegation,
  getNodeDelegation,
  prepareOnboarding,
} from "./onboarding.js";
import { START_CLIENT_JS } from "./start-bundle.js";
import { applyStartPageSecurityHeaders, renderStartHtml } from "./start-page.js";
import { TOS_MARKDOWN, TOS_VERSION, renderTermsHtml, tosHash } from "./terms.js";
import { TunnelRoom } from "./tunnel/room.js";
import { isPermittedTunnelPath } from "./tunnel/route-policy.js";
import type { Env, RuntimeDeps } from "./types.js";

export { TunnelRoom };

const MAX_SMALL_BODY_BYTES = 256 * 1024;
const HELD_PROFILE = "tinycloud.email-held/v1";

function heldIssuersForClient(env: Env) {
  return loadIssuerSet(env)
    .entries.filter((e) => e.profiles.has(HELD_PROFILE))
    .map((e) => ({
      issuerDid: e.issuerDid,
      kid: e.kid,
      alg: e.alg,
      publicKey: e.publicKey,
      vcts: Array.from(e.vcts),
      profiles: Array.from(e.profiles),
      notBefore: e.notBefore,
      retiredAt: e.retiredAt,
      notAfter: e.notAfter,
    }));
}

async function readBody(request: Request, limit: number): Promise<Uint8Array> {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > limit) throw new ApiError(413, "body_too_large", "The request body is too large.");
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength > limit) throw new ApiError(413, "body_too_large", "The request body is too large.");
  return bytes;
}

function parseJsonBody(bytes: Uint8Array, { allowEmpty = false } = {}): Record<string, unknown> {
  if (bytes.byteLength === 0) {
    if (allowEmpty) return {};
    throw new ApiError(400, "invalid_json", "Send a JSON object body.");
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new ApiError(400, "invalid_json", "The body is not valid JSON.");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiError(400, "invalid_json", "Send a JSON object body.");
  }
  return value as Record<string, unknown>;
}

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    throw new ApiError(400, "invalid_request", "Invalid URL path encoding.");
  }
}

function isControlPlaneHost(hostname: string, env: Env): boolean {
  const lower = hostname.toLowerCase();
  const configuredApi = (env.API_HOSTNAME || "").split(":")[0].trim().toLowerCase();
  return (
    lower === "tinycloud.link" ||
    lower === "api.tinycloud.link" ||
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower.endsWith(".workers.dev") ||
    (configuredApi.length > 0 && lower === configuredApi)
  );
}

function singleLabelFromTunnelHost(hostname: string): string | null {
  const lower = hostname.toLowerCase();
  const suffix = `.${REMOTE_DOMAIN_SUFFIX}`;
  if (!lower.endsWith(suffix)) return null;
  const label = lower.slice(0, -suffix.length);
  if (!label || label.includes(".") || !/^[a-z0-9-]{1,63}$/.test(label)) return null;
  return label;
}

function resolveDnsProvider(env: Env, deps: RuntimeDeps): DnsProvider {
  if (deps.dnsProvider) return deps.dnsProvider;
  if (!env.CLOUDFLARE_API_TOKEN || !env.CLOUDFLARE_ZONE_ID) {
    throw new ApiError(
      503,
      "dns_unconfigured",
      "Cloudflare DNS credentials are not configured on this Worker."
    );
  }
  return new CloudflareDnsProvider({
    apiToken: env.CLOUDFLARE_API_TOKEN,
    zoneId: env.CLOUDFLARE_ZONE_ID,
    fetch: deps.fetch,
  });
}

function resolveAcmeIssuer(env: Env, deps: RuntimeDeps, dnsProvider: DnsProvider) {
  if (deps.acmeIssuer) return deps.acmeIssuer;
  return new WebCryptoAcmeIssuer({
    db: env.DB,
    dnsProvider,
    directoryUrl: env.ACME_DIRECTORY_URL || LETSENCRYPT_DIRECTORY_URL,
    email: env.ACME_EMAIL,
    fetch: deps.fetch,
  });
}

async function invoked(
  env: Env,
  request: Request,
  url: URL,
  bytes: Uint8Array,
  resourcePath: string,
  ability: string,
  nowMs: number,
  opts: { checkStanding?: boolean } = {}
) {
  return verifyInvocation({
    db: env.DB,
    authorizationHeader: request.headers.get("Authorization"),
    method: request.method,
    path: url.pathname,
    bodyBytes: bytes,
    resourcePath,
    ability,
    nowMs,
    ...opts,
  });
}

async function handleApi(request: Request, env: Env, url: URL, deps: RuntimeDeps): Promise<Response> {
  const path = url.pathname;
  const method = request.method;
  const nowMs = (deps.now ?? Date.now)();

  if (path === "/api/v1/onboarding/prepare" && method === "POST") {
    const body = parseJsonBody(await readBody(request, MAX_SMALL_BODY_BYTES));
    return apiJson(await prepareOnboarding(env, body, nowMs));
  }
  if (path === "/api/v1/onboarding/complete" && method === "POST") {
    const body = parseJsonBody(await readBody(request, MAX_SMALL_BODY_BYTES));
    return apiJson(await completeOnboarding(env, body, nowMs));
  }
  if (path === "/api/v1/nonce" && method === "POST") {
    const body = parseJsonBody(await readBody(request, MAX_SMALL_BODY_BYTES), { allowEmpty: true });
    return apiJson(
      await issueNonce(
        env.DB,
        { authorizationHeader: request.headers.get("Authorization"), bodyNode: body.node },
        nowMs
      )
    );
  }

  let m = path.match(/^\/api\/v1\/nodes\/([^/]+)\/delegation$/);
  if (m && method === "GET") {
    return apiJson(await getNodeDelegation(env, decodeSegment(m[1]), nowMs));
  }
  if (m && method === "DELETE") {
    const nodeDid = decodeSegment(m[1]);
    const bytes = await readBody(request, MAX_SMALL_BODY_BYTES);
    const inv = await invoked(
      env,
      request,
      url,
      bytes,
      `nodes/${nodeDid}/delegation`,
      "tinycloud.link/delete",
      nowMs,
      { checkStanding: false }
    );
    if (inv.nodeDid !== nodeDid) {
      throw new ApiError(403, "not_permitted", "A node can revoke only its own delegation.");
    }
    const { cids } = await revokeDelegations(env.DB, { nodeDid }, nowMs);
    await disconnectNodeTunnels(env, nodeDid, 4403, "delegation revoked");
    return apiJson({ ok: true, nodeDid, revoked: cids });
  }

  m = path.match(/^\/api\/v1\/delegations\/([^/]+)$/);
  if (m && method === "GET") {
    return apiJson(await getDelegation(env, decodeSegment(m[1])));
  }

  m = path.match(/^\/v1\/names\/([^/]+)$/);
  if (m) {
    const rawName = decodeSegment(m[1]);
    const name = rawName.toLowerCase();
    if (method === "GET") {
      return getName(env, name);
    }
    if (method === "PUT") {
      const bytes = await readBody(request, MAX_SMALL_BODY_BYTES);
      const inv = await invoked(env, request, url, bytes, `names/${name}`, "tinycloud.link/claim", nowMs);
      const body = parseJsonBody(bytes);
      const dnsProvider = resolveDnsProvider(env, deps);
      const res = await putName(env, dnsProvider, inv, name, body, nowMs);
      return apiJson(res.body, res.statusCode);
    }
    if (method === "DELETE") {
      const bytes = await readBody(request, MAX_SMALL_BODY_BYTES);
      const inv = await invoked(env, request, url, bytes, `names/${name}`, "tinycloud.link/delete", nowMs);
      const dnsProvider = resolveDnsProvider(env, deps);
      return apiJson(await deleteName(env, dnsProvider, inv, name, nowMs));
    }
  }

  m = path.match(/^\/v1\/certs\/([^/]+)$/);
  if (m && method === "POST") {
    const name = decodeSegment(m[1]).toLowerCase();
    const bytes = await readBody(request, MAX_SMALL_BODY_BYTES);
    const inv = await invoked(env, request, url, bytes, `names/${name}`, "tinycloud.link/cert", nowMs);
    const body = parseJsonBody(bytes);
    const dnsProvider = resolveDnsProvider(env, deps);
    const acmeIssuer = resolveAcmeIssuer(env, deps, dnsProvider);
    return apiJson(await issueNameCert(env, acmeIssuer, inv, name, body, nowMs));
  }

  if (path.startsWith("/api/admin/")) {
    await assertAdmin(request, env);
    m = path.match(/^\/api\/admin\/name\/([a-zA-Z0-9-]{1,63})$/);
    if (m && method === "GET") {
      return apiJson(await nameInfoAction(env, decodeSegment(m[1]).toLowerCase()));
    }
    if (method === "POST") {
      const body = parseJsonBody(await readBody(request, MAX_SMALL_BODY_BYTES));
      if (path === "/api/admin/ban") {
        return apiJson(await banAction(env, resolveDnsProvider(env, deps), body, nowMs));
      }
      if (path === "/api/admin/unban") {
        return apiJson(await unbanAction(env, resolveDnsProvider(env, deps), body, nowMs));
      }
      if (path === "/api/admin/revoke") {
        return apiJson(await revokeAction(env, body, nowMs));
      }
      if (path === "/api/admin/takedown") {
        return apiJson(await takedownAction(env, resolveDnsProvider(env, deps), body, nowMs));
      }
      if (path === "/api/admin/restore") {
        return apiJson(await restoreAction(env, resolveDnsProvider(env, deps), body, nowMs));
      }
      if (path === "/api/admin/plan") {
        return apiJson(await planAction(env, body, nowMs));
      }
    }
  }

  throw new ApiError(404, "not_found", "No such endpoint.");
}

async function handleControlPlane(
  request: Request,
  env: Env,
  url: URL,
  deps: RuntimeDeps
): Promise<Response> {
  const path = url.pathname;
  const method = request.method;
  const nowMs = (deps.now ?? Date.now)();

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Max-Age": "86400",
      },
    });
  }

  if (path === "/health" && (method === "GET" || method === "HEAD")) {
    return apiJson({ ok: true });
  }

  if ((path === "/terms" || path === "/terms/") && (method === "GET" || method === "HEAD")) {
    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
      Link: '</terms.md>; rel="alternate"; type="text/markdown"',
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'",
    });
    return new Response(renderTermsHtml(await tosHash()), { status: 200, headers });
  }

  if (path === "/terms.md" && (method === "GET" || method === "HEAD")) {
    return new Response(TOS_MARKDOWN, {
      status: 200,
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "Access-Control-Allow-Origin": "*",
        "X-TinyCloud-Terms-Version": TOS_VERSION,
        "X-TinyCloud-Terms-Sha256": await tosHash(),
      },
    });
  }

  if ((path === "/start" || path === "/start/") && method === "GET") {
    const nodeDid = url.searchParams.get("node") || url.searchParams.get("agent") || "";
    const startRequest = url.searchParams.get("req") || "";
    const nameParam = url.searchParams.get("name") || url.searchParams.get("handle") || "";
    const renewParam = url.searchParams.get("renew");
    const html = renderStartHtml({
      nodeDid,
      startRequest,
      startRequestState: startRequest
        ? checkStartRequest(startRequest, nodeDid, nowMs)
        : { ok: false, reason: "missing" },
      name: nameParam.toLowerCase(),
      days: url.searchParams.get("days"),
      renew: renewParam === "1" || renewParam === "true",
      tosHash: await tosHash(),
      pinnedIssuers: heldIssuersForClient(env),
    });
    const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
    applyStartPageSecurityHeaders(headers);
    return new Response(html, { status: 200, headers });
  }

  if (path === "/start/start.js" && method === "GET") {
    return new Response(START_CLIENT_JS, {
      status: 200,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  if (path === "/start/openkey.js" && method === "GET") {
    if (!env.ASSETS) {
      return apiJson(
        { error: "start_module_unavailable", message: "The sign-in module is unavailable. Try again shortly." },
        503
      );
    }
    const assetRes = await env.ASSETS.fetch(new Request(new URL("/start/openkey.js", request.url), { method: "GET" }));
    if (!assetRes.ok) {
      return apiJson(
        { error: "start_module_unavailable", message: "The sign-in module is unavailable. Try again shortly." },
        503
      );
    }
    const headers = new Headers({
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    });
    const etag = assetRes.headers.get("etag");
    if (etag) headers.set("ETag", etag);
    return new Response(assetRes.body, { status: 200, headers });
  }

  const tunnelMatch = path.match(/^\/v1\/tunnel\/([^/]+)\/?$/);
  if (tunnelMatch && method === "GET") {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return apiJson({ error: "upgrade_required", message: "WebSocket upgrade required." }, 426);
    }
    let name: string;
    try {
      name = decodeSegment(tunnelMatch[1]).toLowerCase();
    } catch (err) {
      return apiErrorResponse(err);
    }
    if (!/^[a-z0-9-]{1,63}$/.test(name)) {
      return apiJson({ error: "invalid_name", message: "Invalid tunnel name." }, 400);
    }
    const id = env.TUNNEL_ROOMS.idFromName(name);
    return env.TUNNEL_ROOMS.get(id).fetch(request);
  }

  if (path.startsWith("/api/v1/") || path.startsWith("/v1/") || path.startsWith("/api/admin/")) {
    try {
      return await handleApi(request, env, url, deps);
    } catch (err) {
      if (!(err instanceof ApiError)) {
        console.error("[tinycloud.link api]", err instanceof Error ? err.message : String(err));
      }
      return apiErrorResponse(err);
    }
  }

  return apiJson({ error: "not_found", message: "No such endpoint." }, 404);
}

export function createWorker(deps: RuntimeDeps = {}): ExportedHandler<Env> {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      const url = new URL(request.url);
      if (isControlPlaneHost(url.hostname, env)) {
        return handleControlPlane(request, env, url, deps);
      }

      const label = singleLabelFromTunnelHost(url.hostname);
      if (!label) {
        return new Response("Unknown host", { status: 404 });
      }

      if (!isPermittedTunnelPath(url.pathname)) {
        return new Response(JSON.stringify({ error: "route not permitted over tunnel" }), {
          status: 403,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }

      const id = env.TUNNEL_ROOMS.idFromName(label);
      return env.TUNNEL_ROOMS.get(id).fetch(request);
    },
  };
}

export default createWorker();
