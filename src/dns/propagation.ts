// DNS-over-HTTPS (DoH) TXT propagation checker for Cloudflare Workers.
// Queries Cloudflare DoH and Google DoH over standard fetch() with per-query timeouts.

export const CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query";
export const GOOGLE_DOH_URL = "https://dns.google/resolve";

const DEFAULT_INITIAL_DELAY_MS = 5_000;
const DEFAULT_POLL_INTERVAL_MS = 2_000;
const DEFAULT_AUTHORITATIVE_GRACE_MS = 5_000;
const DEFAULT_TIMEOUT_MS = 90_000;
const DEFAULT_QUERY_TIMEOUT_MS = 5_000;

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

export interface WaitForTxtPropagationOptions {
  initialDelayMs?: number;
  timeoutMs?: number;
  pollIntervalMs?: number;
  graceMs?: number;
  queryTimeoutMs?: number;
  primaryDohUrl?: string;
  secondaryDohUrl?: string;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseTxtData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) return trimmed;
  let out = "";
  let i = 0;
  while (i < trimmed.length) {
    while (i < trimmed.length && /\s/.test(trimmed[i])) i++;
    if (i >= trimmed.length) break;
    if (trimmed[i] === '"') {
      i++;
      while (i < trimmed.length && trimmed[i] !== '"') {
        if (trimmed[i] === "\\" && i + 1 < trimmed.length) {
          i++;
        }
        out += trimmed[i++];
      }
      if (trimmed[i] === '"') i++;
    } else {
      while (i < trimmed.length && !/\s/.test(trimmed[i])) {
        out += trimmed[i++];
      }
    }
  }
  return out;
}

async function queryDohTxt(
  fetchImpl: typeof fetch,
  baseUrl: string,
  recordName: string,
  expectedValue: string,
  queryTimeoutMs: number
): Promise<boolean> {
  const url = `${baseUrl}?name=${encodeURIComponent(recordName)}&type=TXT`;
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const requestPromise = fetchImpl(url, {
    headers: { Accept: "application/dns-json" },
    ...(controller ? { signal: controller.signal } : {}),
  })
    .then(async (res) => {
      if (!res.ok) return false;
      const json = (await res.json()) as DohResponse;
      if (!Array.isArray(json.Answer)) return false;
      return json.Answer.some(
        (ans) => ans.type === 16 && typeof ans.data === "string" && parseTxtData(ans.data) === expectedValue
      );
    })
    .catch(() => false);

  const timeoutPromise = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => {
      controller?.abort();
      resolve(false);
    }, queryTimeoutMs);
  });

  try {
    return await Promise.race([requestPromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Polls DNS-over-HTTPS until the ACME DNS-01 TXT value is visible on Google DoH
 * or consistently visible on Cloudflare DoH for `graceMs`.
 */
export async function waitForTxtPropagation(
  recordName: string,
  expectedValue: string,
  options: WaitForTxtPropagationOptions = {}
): Promise<void> {
  const initialDelayMs = options.initialDelayMs ?? DEFAULT_INITIAL_DELAY_MS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const graceMs = options.graceMs ?? DEFAULT_AUTHORITATIVE_GRACE_MS;
  const queryTimeoutMs = options.queryTimeoutMs ?? DEFAULT_QUERY_TIMEOUT_MS;
  const primaryDohUrl = options.primaryDohUrl ?? CLOUDFLARE_DOH_URL;
  const secondaryDohUrl = options.secondaryDohUrl ?? GOOGLE_DOH_URL;
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const sleep = options.sleep ?? defaultSleep;
  const now = options.now ?? (() => Date.now());

  const start = now();
  if (initialDelayMs > 0) {
    await sleep(initialDelayMs);
  }

  let primaryFirstVisibleAt: number | null = null;

  for (;;) {
    const [secondaryVisible, primaryVisible] = await Promise.all([
      queryDohTxt(fetchImpl, secondaryDohUrl, recordName, expectedValue, queryTimeoutMs),
      queryDohTxt(fetchImpl, primaryDohUrl, recordName, expectedValue, queryTimeoutMs),
    ]);

    if (secondaryVisible) {
      return;
    }

    if (primaryVisible) {
      if (primaryFirstVisibleAt === null) {
        primaryFirstVisibleAt = now();
      }
      if (now() - primaryFirstVisibleAt >= graceMs) {
        return;
      }
    } else {
      primaryFirstVisibleAt = null;
    }

    if (now() - start >= timeoutMs) {
      throw new Error(
        `timed out after ${timeoutMs}ms waiting for ${recordName} TXT record (expected "${expectedValue}") to propagate`
      );
    }

    await sleep(pollIntervalMs);
  }
}
