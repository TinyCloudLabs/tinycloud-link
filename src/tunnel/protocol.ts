/**
 * Wire protocol for the tunnel relay's HTTP-over-WebSocket framing.
 *
 * A node opens one outbound WebSocket to wss://api.tinycloud.link/v1/tunnel/<name>
 * and authenticates with a single `TunnelAuthFrame` containing a compact UCAN
 * authorization (`{ type: "auth", authorization: "<ucan>" }`). After the relay
 * replies `{"type":"ack"}`, all subsequent frames carry proxied HTTP requests
 * and responses.
 */

export const MAX_FRAME_PAYLOAD_BYTES = 1 * 1024 * 1024;
export const BODY_CHUNK_BYTES = 256 * 1024;
export const DEFAULT_MAX_BODY_BYTES = 25 * 1024 * 1024;

export interface TunnelAuthFrame {
  type: "auth";
  authorization: string;
}

export interface TunnelAckFrame {
  type: "ack";
}

export interface TunnelErrorFrame {
  type: "error";
  id?: string;
  message: string;
}

export interface TunnelRequestFrame {
  type: "request";
  id: string;
  method: string;
  path: string;
  headers: Array<[string, string]>;
}

export interface TunnelRequestBodyFrame {
  type: "requestBody";
  id: string;
  chunk: string;
  done: boolean;
}

export interface TunnelResponseFrame {
  type: "response";
  id: string;
  status: number;
  headers: Array<[string, string]>;
}

export interface TunnelResponseBodyFrame {
  type: "responseBody";
  id: string;
  chunk: string;
  done: boolean;
}

export type TunnelFrame =
  | TunnelAuthFrame
  | TunnelAckFrame
  | TunnelErrorFrame
  | TunnelRequestFrame
  | TunnelRequestBodyFrame
  | TunnelResponseFrame
  | TunnelResponseBodyFrame;

export function encodeFrame(frame: TunnelFrame): string {
  return JSON.stringify(frame);
}

export function parseFrame(raw: string): TunnelFrame {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("frame is not valid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || typeof (parsed as { type?: unknown }).type !== "string") {
    throw new Error('frame must be an object with a string "type"');
  }
  return parsed as TunnelFrame;
}
