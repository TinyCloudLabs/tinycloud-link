export const LINK_DOMAIN = "tinycloud.link";
export const APEX_ORIGIN = "https://tinycloud.link";
export const API_ORIGIN = "https://api.tinycloud.link";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(status: number, code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export function startUrl(nodeDid?: string): string {
  return nodeDid ? `${APEX_ORIGIN}/start?node=${encodeURIComponent(nodeDid)}` : `${APEX_ORIGIN}/start`;
}

export function notPermitted(): ApiError {
  return new ApiError(
    403,
    "not_permitted",
    "This account cannot use tinycloud.link. Contact https://feedback.tinycloud.xyz if you believe this is a mistake."
  );
}

export function apiJson(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

export function apiErrorResponse(err: unknown): Response {
  if (err instanceof ApiError) {
    return apiJson({ error: err.code, message: err.message, ...err.extra }, err.status);
  }
  return apiJson(
    { error: "internal_error", message: "Something went wrong on tinycloud.link. Try again in a minute." },
    500
  );
}
