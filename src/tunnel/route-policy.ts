export const EXACT_PERMITTED_TUNNEL_PATHS: readonly string[] = [
  "/healthz",
  "/info",
  "/version",
  "/invoke",
  "/delegate",
  "/revoke",
  "/attestation",
];

export const PREFIX_PERMITTED_TUNNEL_PATHS: readonly string[] = [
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

export const STRIPPED_TUNNEL_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "host",
  "cookie",
]);

export const STRIPPED_TUNNEL_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "set-cookie",
]);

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

/**
 * Returns true only when `rawPath` resolves to a public TinyCloud protocol
 * route on tinycloud-node, normalizing percent-encoded segments and rejecting
 * non-canonical path segments.
 */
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
