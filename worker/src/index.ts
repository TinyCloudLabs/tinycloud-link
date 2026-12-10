/**
 * Cloudflare Worker front for `*.tinycloud.link`.
 *
 * dstack-ingress (the L4 proxy in front of the tinycloud-link relay on
 * Phala) handles the single control-plane hostname api.tinycloud.link.
 * Cloudflare fronts the wildcard instead: Cloudflare Universal SSL covers
 * every first-level `*.tinycloud.link` hostname, and a proxied DNS record
 * (`*` -> api.tinycloud.link) routes all of that traffic to this Worker.
 *
 * For tunnel hostnames, this Worker validates that the request path matches
 * a permitted TinyCloud node protocol route, omits Cookie/Set-Cookie headers,
 * and forwards the request to `https://api.tinycloud.link` with
 * `X-Forwarded-Host` and `X-Front-Secret`.
 */

const ORIGIN_HOSTNAME = "api.tinycloud.link";
const ORIGIN_ORIGIN = `https://${ORIGIN_HOSTNAME}`;

const EXACT_PERMITTED_TUNNEL_PATHS: readonly string[] = [
  "/healthz",
  "/info",
  "/version",
  "/invoke",
  "/delegate",
  "/revoke",
  "/attestation",
];

const PREFIX_PERMITTED_TUNNEL_PATHS: readonly string[] = [
  "/.well-known/tinycloud/",
  "/.well-known/encryption/",
  "/delegation/",
  "/session/",
  "/signed/",
  "/hooks/",
  "/public/",
  "/encryption/",
  "/policy/v3/",
  "/peer/",
];

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const WHITESPACE_RE = /\s/;
const PERCENT_SEQUENCE_RE = /(?:%[0-9a-fA-F]{2})+/g;

function decodeSafePass(value: string): string {
  return value.replace(PERCENT_SEQUENCE_RE, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
}

function normalizeAndValidateCandidate(candidate: string): string | null {
  if (!candidate.startsWith("/")) return null;
  if (candidate.includes("\\") || candidate.includes("://") || CONTROL_CHAR_RE.test(candidate)) {
    return null;
  }

  const rawSegments = candidate.split("/");
  const cleanSegments: string[] = [];
  for (const segment of rawSegments) {
    if (segment === "." || segment === "..") {
      return null;
    }
    if (segment.length > 0) {
      cleanSegments.push(segment);
    }
  }

  if (cleanSegments.length === 0) {
    return "/";
  }
  const joined = `/${cleanSegments.join("/")}`;
  return candidate.endsWith("/") && joined !== "/" ? `${joined}/` : joined;
}

function matchesAllowList(normalizedPath: string): boolean {
  if (EXACT_PERMITTED_TUNNEL_PATHS.includes(normalizedPath)) {
    return true;
  }
  return PREFIX_PERMITTED_TUNNEL_PATHS.some((prefix) => normalizedPath.startsWith(prefix));
}

export function isPermittedTunnelPath(rawPath: string): boolean {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) {
    return false;
  }

  const qIdx = rawPath.indexOf("?");
  const hIdx = rawPath.indexOf("#");
  let end = rawPath.length;
  if (qIdx !== -1 && qIdx < end) end = qIdx;
  if (hIdx !== -1 && hIdx < end) end = hIdx;
  const pathOnly = rawPath.slice(0, end);

  if (
    pathOnly.length === 0 ||
    pathOnly.includes("\\") ||
    pathOnly.includes("://") ||
    WHITESPACE_RE.test(pathOnly) ||
    CONTROL_CHAR_RE.test(pathOnly)
  ) {
    return false;
  }

  let pass1: string;
  try {
    pass1 = decodeURIComponent(pathOnly);
  } catch {
    return false;
  }
  const pass2 = decodeSafePass(pass1);
  const pass3 = decodeSafePass(pass2);

  for (const candidate of [pathOnly, pass1, pass2, pass3]) {
    const normalized = normalizeAndValidateCandidate(candidate);
    if (!normalized || !matchesAllowList(normalized)) {
      return false;
    }
  }
  return true;
}

export interface Env {
  /**
   * Shared secret proving a request was actually forwarded by this Worker.
   * Set via `wrangler secret put FRONT_SECRET` -- never committed to
   * wrangler.toml. Must match the relay's TUNNEL_FRONT_SECRET.
   */
  FRONT_SECRET: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const originUrl = new URL(`${url.pathname}${url.search}`, ORIGIN_ORIGIN);
    const isTunnelHost = url.hostname.toLowerCase() !== ORIGIN_HOSTNAME;

    if (isTunnelHost && !isPermittedTunnelPath(url.pathname)) {
      return new Response(JSON.stringify({ error: "route not permitted over tunnel" }), {
        status: 403,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }

    const headers = new Headers(request.headers);
    headers.delete("host");

    if (isTunnelHost) {
      headers.delete("cookie");
      headers.set("X-Forwarded-Host", url.hostname);
      headers.set("X-Front-Secret", env.FRONT_SECRET);
    }

    const init: RequestInit = {
      method: request.method,
      headers,
      redirect: "manual",
    };

    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = request.body as unknown as BodyInit;
      (init as { duplex?: "half" }).duplex = "half";
    }

    const resp = await fetch(originUrl, init);
    if (!isTunnelHost || (resp as Response & { webSocket?: unknown }).webSocket) {
      return resp;
    }

    const outHeaders = new Headers(resp.headers);
    outHeaders.delete("set-cookie");
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  },
};
