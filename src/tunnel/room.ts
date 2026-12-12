// TunnelRoom Durable Object using Cloudflare WebSocket Hibernation API.
// Standard (ctx: DurableObjectState, env: Env) signature runs in both Wrangler and Node tests.

import { ApiError } from "../api-error.js";
import { verifyInvocation } from "../invocation.js";
import { REMOTE_DOMAIN_SUFFIX } from "../names.js";
import type { Env } from "../types.js";
import {
  BODY_CHUNK_BYTES,
  DEFAULT_MAX_BODY_BYTES,
  MAX_FRAME_PAYLOAD_BYTES,
  encodeFrame,
  parseFrame,
} from "./protocol.js";
import { TunnelQuotaLimiter } from "./rate-limit.js";
import {
  STRIPPED_TUNNEL_REQUEST_HEADERS,
  STRIPPED_TUNNEL_RESPONSE_HEADERS,
  isPermittedTunnelPath,
} from "./route-policy.js";

export const CLOSE_BAD_FRAME = 4400;
export const CLOSE_INVALID_AUTH = 4401;
export const CLOSE_FORBIDDEN = 4403;
export const CLOSE_NAME_NOT_CLAIMED = 4404;
export const CLOSE_AUTH_TIMEOUT = 4408;
export const CLOSE_SUPERSEDED = 4410;
export const CLOSE_TOO_LARGE = 1009;

const DEFAULT_AUTH_TIMEOUT_MS = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const EMPTY_BYTES = new Uint8Array(0);
const TUNNEL_UPGRADE_PATH_RE = /^\/v1\/tunnel\/([^/]+)\/?$/;

export interface TunnelAttachment {
  authenticated: boolean;
  name: string;
  connectedAt: number;
  nodeDid?: string;
  rootDid?: string;
  delegationCid?: string;
  expiresAt?: string;
}

interface PendingProxyRequest {
  ws: WebSocket;
  status?: number;
  headers?: Array<[string, string]>;
  bodyChunks: Uint8Array[];
  bodyBytes: number;
  maxResponseBytes: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (res: { status: number; headers: Array<[string, string]>; body: Uint8Array }) => void;
  reject: (err: Error) => void;
}

export class TunnelProxyError extends Error {}
export class TunnelProxyTimeoutError extends TunnelProxyError {}
export class TunnelProxyBodyTooLargeError extends TunnelProxyError {}
class RequestBodyTooLargeError extends Error {}

export interface TunnelRoomOptions {
  authTimeoutMs?: number;
  requestTimeoutMs?: number;
  quotaLimiter?: TunnelQuotaLimiter;
  now?: () => number;
}

function uint8ToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  if (!b64) return EMPTY_BYTES;
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function concatUint8Arrays(chunks: Uint8Array[], totalBytes: number): Uint8Array {
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function readLimitedBody(request: Request, maxBytes: number): Promise<Uint8Array> {
  if (!request.body) return EMPTY_BYTES;

  const contentLength = request.headers.get("content-length");
  if (contentLength !== null && Number(contentLength) > maxBytes) {
    throw new RequestBodyTooLargeError();
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new RequestBodyTooLargeError();
    }
    chunks.push(value);
  }
  return concatUint8Arrays(chunks, total);
}

function webSocketUpgradeResponse(client: WebSocket): Response {
  try {
    return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
  } catch {
    return { status: 101, webSocket: client, headers: new Headers() } as unknown as Response;
  }
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function nameFromTunnelHost(hostname: string): string {
  const lower = hostname.toLowerCase();
  const suffix = `.${REMOTE_DOMAIN_SUFFIX}`;
  if (lower.endsWith(suffix)) {
    const label = lower.slice(0, -suffix.length);
    if (label && !label.includes(".")) return label;
  }
  return "";
}

export class TunnelRoom {
  private readonly pendingRequests = new Map<string, PendingProxyRequest>();
  private readonly authTimeoutMs: number;
  private readonly requestTimeoutMs: number;
  private readonly quotaLimiter: TunnelQuotaLimiter;
  private readonly now: () => number;

  constructor(
    private readonly ctx: DurableObjectState,
    private readonly env: Env,
    opts: TunnelRoomOptions = {}
  ) {
    this.authTimeoutMs = opts.authTimeoutMs ?? DEFAULT_AUTH_TIMEOUT_MS;
    this.requestTimeoutMs = opts.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.quotaLimiter = opts.quotaLimiter ?? new TunnelQuotaLimiter();
    this.now = opts.now ?? (() => Date.now());

    if (
      typeof WebSocketRequestResponsePair === "function" &&
      typeof this.ctx.setWebSocketAutoResponse === "function"
    ) {
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    }
  }

  private getMaxBodyBytes(): number {
    if (this.env.TUNNEL_MAX_BODY_BYTES !== undefined) {
      const parsed = Number(this.env.TUNNEL_MAX_BODY_BYTES);
      if (Number.isFinite(parsed) && parsed > 0) return parsed;
    }
    return DEFAULT_MAX_BODY_BYTES;
  }

  private failPendingForSocket(ws: WebSocket, reason: string): void {
    for (const [id, req] of this.pendingRequests.entries()) {
      if (req.ws === ws) {
        clearTimeout(req.timer);
        this.pendingRequests.delete(id);
        req.reject(new TunnelProxyError(reason));
      }
    }
  }

  private closeSocketSafely(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason.slice(0, 120));
    } catch {
      // Ignore already-closed sockets
    }
    this.failPendingForSocket(ws, `tunnel socket closed (${code}): ${reason}`);
  }

  private findAuthenticatedSocket(): { ws: WebSocket; attachment: TunnelAttachment } | null {
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as TunnelAttachment | null;
      if (att?.authenticated) {
        return { ws, attachment: att };
      }
    }
    return null;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/__internal/disconnect" && request.method === "POST") {
      let body: { code?: number; reason?: string } = {};
      try {
        body = (await request.json()) as { code?: number; reason?: string };
      } catch {
        body = {};
      }
      const code = typeof body.code === "number" ? body.code : CLOSE_FORBIDDEN;
      const reason = typeof body.reason === "string" ? body.reason : "connection closed";
      const sockets = this.ctx.getWebSockets();
      for (const ws of sockets) {
        this.closeSocketSafely(ws, code, reason);
      }
      return jsonResponse({ ok: true, closed: sockets.length });
    }

    if (url.pathname === "/__internal/status" && request.method === "GET") {
      const active = this.findAuthenticatedSocket();
      if (!active) return jsonResponse({ connected: false });
      return jsonResponse({
        connected: true,
        nodeDid: active.attachment.nodeDid,
        rootDid: active.attachment.rootDid,
        delegationCid: active.attachment.delegationCid,
        expiresAt: active.attachment.expiresAt,
      });
    }

    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const match = TUNNEL_UPGRADE_PATH_RE.exec(url.pathname);
      if (!match) {
        return jsonResponse({ error: "invalid tunnel upgrade path" }, 404);
      }
      const name = decodeURIComponent(match[1]).toLowerCase();
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server, ["pending"]);
      server.serializeAttachment({
        authenticated: false,
        name,
        connectedAt: this.now(),
      } satisfies TunnelAttachment);
      await this.ctx.storage.setAlarm(this.now() + this.authTimeoutMs);
      return webSocketUpgradeResponse(client);
    }

    return this.handleProxiedHttp(request, url);
  }

  private async handleProxiedHttp(request: Request, url: URL): Promise<Response> {
    if (!isPermittedTunnelPath(url.pathname)) {
      return jsonResponse({ error: "route not permitted over tunnel" }, 403);
    }

    const name =
      request.headers.get("x-tinycloud-tunnel-name")?.toLowerCase() ||
      nameFromTunnelHost(url.hostname) ||
      this.findAuthenticatedSocket()?.attachment.name ||
      "";

    const active = this.findAuthenticatedSocket();
    if (!active) {
      return jsonResponse({ error: `no active tunnel for "${name}"` }, 502);
    }

    const expiresMs = active.attachment.expiresAt ? Date.parse(active.attachment.expiresAt) : 0;
    if (!Number.isFinite(expiresMs) || expiresMs <= this.now()) {
      this.closeSocketSafely(active.ws, CLOSE_FORBIDDEN, "delegation expired");
      return jsonResponse({ error: `no active tunnel for "${name}"` }, 502);
    }

    const maxBodyBytes = this.getMaxBodyBytes();
    let body: Uint8Array;
    try {
      body = await readLimitedBody(request, maxBodyBytes);
    } catch (err) {
      if (err instanceof RequestBodyTooLargeError) {
        return jsonResponse({ error: `request body exceeds ${maxBodyBytes} byte limit` }, 413);
      }
      throw err;
    }

    const quotaKey = name || active.attachment.name;
    const reqQuota = this.quotaLimiter.checkAndConsumeRequest(quotaKey, body.byteLength, this.now());
    if (!reqQuota.allowed) {
      return this.quotaExceededResponse(reqQuota.retryAfterSeconds);
    }

    const headers: Array<[string, string]> = [];
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (STRIPPED_TUNNEL_REQUEST_HEADERS.has(lower) || lower === "x-tinycloud-tunnel-name") return;
      headers.push([key, value]);
    });

    try {
      const response = await this.proxyOverSocket(
        active.ws,
        {
          method: request.method,
          path: `${url.pathname}${url.search}`,
          headers,
          body,
        },
        maxBodyBytes
      );

      const resQuota = this.quotaLimiter.recordResponseBytes(quotaKey, response.body.byteLength, this.now());
      if (!resQuota.allowed) {
        return this.quotaExceededResponse(resQuota.retryAfterSeconds);
      }

      const responseHeaders = new Headers();
      for (const [key, value] of response.headers) {
        if (STRIPPED_TUNNEL_RESPONSE_HEADERS.has(key.toLowerCase())) continue;
        responseHeaders.append(key, value);
      }
      const responseBody = new Uint8Array(response.body.byteLength);
      responseBody.set(response.body);
      return new Response(responseBody, {
        status: response.status,
        headers: responseHeaders,
      });
    } catch (err) {
      if (err instanceof TunnelProxyTimeoutError) {
        return jsonResponse({ error: "tunnel request timed out" }, 504);
      }
      if (err instanceof TunnelProxyError) {
        return jsonResponse({ error: "tunnel request failed" }, 502);
      }
      throw err;
    }
  }

  private quotaExceededResponse(retryAfterSeconds: number): Response {
    return jsonResponse(
      {
        error: "per-name relay quota exceeded",
        code: "RELAY_QUOTA_EXCEEDED",
        hint: "Free tinycloud.link relay usage is capped per node. Use your local LAN URL (*.local.tinycloud.link) or direct HTTPS on your own host for higher volume.",
      },
      429,
      { "Retry-After": String(retryAfterSeconds) }
    );
  }

  private proxyOverSocket(
    ws: WebSocket,
    req: { method: string; path: string; headers: Array<[string, string]>; body: Uint8Array },
    maxResponseBytes: number
  ): Promise<{ status: number; headers: Array<[string, string]>; body: Uint8Array }> {
    const id = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRequests.delete(id);
        reject(new TunnelProxyTimeoutError(`tunnel request ${id} timed out after ${this.requestTimeoutMs}ms`));
      }, this.requestTimeoutMs);

      this.pendingRequests.set(id, {
        ws,
        bodyChunks: [],
        bodyBytes: 0,
        maxResponseBytes,
        timer,
        resolve,
        reject,
      });

      try {
        ws.send(
          encodeFrame({
            type: "request",
            id,
            method: req.method,
            path: req.path,
            headers: req.headers,
          })
        );

        let offset = 0;
        do {
          const end = Math.min(offset + BODY_CHUNK_BYTES, req.body.byteLength);
          const done = end >= req.body.byteLength;
          ws.send(
            encodeFrame({
              type: "requestBody",
              id,
              chunk: uint8ToBase64(req.body.subarray(offset, end)),
              done,
            })
          );
          offset = end;
        } while (offset < req.body.byteLength);
      } catch (err) {
        clearTimeout(timer);
        this.pendingRequests.delete(id);
        reject(new TunnelProxyError(err instanceof Error ? err.message : "failed to send frame"));
      }
    });
  }

  async alarm(): Promise<void> {
    const now = this.now();
    let nextAlarm: number | null = null;

    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as TunnelAttachment | null;
      if (!att || att.authenticated) continue;
      const deadline = att.connectedAt + this.authTimeoutMs;
      if (now >= deadline) {
        this.closeSocketSafely(ws, CLOSE_AUTH_TIMEOUT, "no auth frame received in time");
      } else if (nextAlarm === null || deadline < nextAlarm) {
        nextAlarm = deadline;
      }
    }

    if (nextAlarm !== null) {
      await this.ctx.storage.setAlarm(nextAlarm);
    }
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const byteLength =
      typeof message === "string" ? new TextEncoder().encode(message).byteLength : message.byteLength;
    if (byteLength > MAX_FRAME_PAYLOAD_BYTES) {
      this.closeSocketSafely(ws, CLOSE_TOO_LARGE, "frame exceeds max payload");
      return;
    }

    const state = ws.deserializeAttachment() as TunnelAttachment | null;
    if (!state) {
      this.closeSocketSafely(ws, CLOSE_BAD_FRAME, "missing socket state");
      return;
    }

    if (!state.authenticated) {
      await this.authenticateSocket(ws, state, message);
      return;
    }

    if (typeof message !== "string") return;
    let frame;
    try {
      frame = parseFrame(message);
    } catch {
      return;
    }

    if (!("id" in frame) || typeof frame.id !== "string") return;
    const pending = this.pendingRequests.get(frame.id);
    if (!pending || pending.ws !== ws) return;

    if (frame.type === "response") {
      pending.status = frame.status;
      pending.headers = frame.headers;
      return;
    }

    if (frame.type === "responseBody") {
      if (frame.chunk.length > 0) {
        let chunk: Uint8Array;
        try {
          chunk = base64ToUint8(frame.chunk);
        } catch {
          clearTimeout(pending.timer);
          this.pendingRequests.delete(frame.id);
          pending.reject(new TunnelProxyError(`invalid base64 chunk for request ${frame.id}`));
          return;
        }
        pending.bodyBytes += chunk.byteLength;
        if (pending.bodyBytes > pending.maxResponseBytes) {
          try {
            ws.send(
              encodeFrame({
                type: "error",
                id: frame.id,
                message: `response body exceeds ${pending.maxResponseBytes} byte limit`,
              })
            );
          } catch {
            // Ignore send error
          }
          clearTimeout(pending.timer);
          this.pendingRequests.delete(frame.id);
          pending.reject(
            new TunnelProxyBodyTooLargeError(
              `response body for request ${frame.id} exceeded ${pending.maxResponseBytes} bytes`
            )
          );
          return;
        }
        pending.bodyChunks.push(chunk);
      }

      if (frame.done) {
        clearTimeout(pending.timer);
        this.pendingRequests.delete(frame.id);
        if (pending.status === undefined || pending.headers === undefined) {
          pending.reject(new TunnelProxyError(`request ${frame.id} completed without a response head`));
          return;
        }
        pending.resolve({
          status: pending.status,
          headers: pending.headers,
          body: concatUint8Arrays(pending.bodyChunks, pending.bodyBytes),
        });
      }
      return;
    }

    if (frame.type === "error") {
      clearTimeout(pending.timer);
      this.pendingRequests.delete(frame.id);
      pending.reject(new TunnelProxyError(`node reported an error for request ${frame.id}: ${frame.message}`));
    }
  }

  private async authenticateSocket(
    ws: WebSocket,
    state: TunnelAttachment,
    message: string | ArrayBuffer
  ): Promise<void> {
    if (typeof message !== "string") {
      this.closeSocketSafely(ws, CLOSE_BAD_FRAME, "auth frame must be text");
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      this.closeSocketSafely(ws, CLOSE_BAD_FRAME, "auth frame is not valid JSON");
      return;
    }

    const frame = parsed as { type?: unknown; authorization?: unknown } | null;
    if (
      !frame ||
      typeof frame !== "object" ||
      frame.type !== "auth" ||
      typeof frame.authorization !== "string" ||
      frame.authorization.length === 0
    ) {
      this.closeSocketSafely(ws, CLOSE_BAD_FRAME, 'auth frame must be {"type":"auth","authorization":"..."}');
      return;
    }

    let inv;
    try {
      inv = await verifyInvocation({
        db: this.env.DB,
        authorizationHeader: `Bearer ${frame.authorization}`,
        method: "CONNECT",
        path: `/v1/tunnel/${state.name}`,
        bodyBytes: EMPTY_BYTES,
        resourcePath: `names/${state.name}`,
        ability: "tinycloud.link/tunnel",
        nowMs: this.now(),
      });
    } catch (err) {
      if (err instanceof ApiError) {
        const closeCode =
          err.status === 401
            ? CLOSE_INVALID_AUTH
            : err.status === 403
              ? CLOSE_FORBIDDEN
              : CLOSE_BAD_FRAME;
        this.closeSocketSafely(ws, closeCode, err.message);
        return;
      }
      this.closeSocketSafely(ws, 1011, "internal error during authentication");
      return;
    }

    const row = await this.env.DB.prepare(
      "SELECT name, root_did, node_did, status FROM link_names WHERE name = ?"
    )
      .bind(state.name)
      .first<{ name: string; root_did: string; node_did: string; status: string }>();

    if (!row) {
      this.closeSocketSafely(ws, CLOSE_NAME_NOT_CLAIMED, "name is not claimed; claim it via PUT /v1/names/:name first");
      return;
    }
    if (row.status !== "active") {
      this.closeSocketSafely(ws, CLOSE_FORBIDDEN, "name is not active");
      return;
    }
    if (row.root_did !== inv.rootDid || row.node_did !== inv.nodeDid) {
      this.closeSocketSafely(ws, CLOSE_FORBIDDEN, "caller does not own this name");
      return;
    }

    // Evict any existing authenticated connection for this name ("newest wins")
    for (const other of this.ctx.getWebSockets()) {
      if (other === ws) continue;
      const otherAtt = other.deserializeAttachment() as TunnelAttachment | null;
      if (otherAtt?.authenticated) {
        this.closeSocketSafely(other, CLOSE_SUPERSEDED, "superseded by a newer connection");
      }
    }

    ws.serializeAttachment({
      authenticated: true,
      name: state.name,
      nodeDid: inv.nodeDid,
      rootDid: inv.rootDid,
      delegationCid: inv.delegationCid,
      expiresAt: inv.delegationExpiresAt,
      connectedAt: state.connectedAt,
    } satisfies TunnelAttachment);

    ws.send(encodeFrame({ type: "ack" }));
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    this.failPendingForSocket(ws, `tunnel socket closed (${code}): ${reason}`);
  }

  async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    this.failPendingForSocket(ws, error instanceof Error ? error.message : "tunnel socket error");
  }
}
