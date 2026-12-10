/**
 * In-memory sliding-window attempt counter for the tunnel WS upgrade path
 * (per-IP connection attempts, per-name churn). Same count/prune pattern as
 * the Postgres-backed cert-issuance rate limiter (src/postgres.ts's
 * PostgresCertRateLimiter and its in-memory test double), but deliberately
 * not backed by Postgres: these are short (per-minute) windows checked on
 * every single upgrade attempt, before any Postgres read happens (see
 * src/tunnel/upgrade.ts) -- adding a Postgres round trip here would defeat
 * the point, and resetting on process restart is fine for this use case.
 */
export class AttemptLimiter {
  private readonly attempts = new Map<string, number[]>();

  /** Records one attempt for `key` now, and returns how many attempts for `key` fall within the last `windowMs` (including this one), pruning older entries as a side effect. */
  recordAndCount(key: string, windowMs: number): number {
    const cutoff = Date.now() - windowMs;
    const existing = this.attempts.get(key);
    const pruned = existing ? existing.filter((at) => at >= cutoff) : [];
    pruned.push(Date.now());
    this.attempts.set(key, pruned);
    return pruned.length;
  }
}

export const DEFAULT_TUNNEL_NAME_REQ_LIMIT_PER_HOUR = 10_000;
export const DEFAULT_TUNNEL_NAME_BYTES_LIMIT_PER_DAY = 512 * 1024 * 1024; // 512 MiB

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const REQ_BUCKET_MS = 60 * 1000; // 1-minute buckets (<= 61 buckets per name)
const BYTE_BUCKET_MS = 15 * 60 * 1000; // 15-minute buckets (<= 97 buckets per name)

export interface TunnelQuotaLimiterOptions {
  readonly requestsPerHour?: number;
  readonly bytesPerDay?: number;
}

export type TunnelQuotaCheckResult =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: "requests" | "bytes"; readonly retryAfterSeconds: number };

class BucketedCounter {
  private readonly windows = new Map<string, Map<number, number>>();

  constructor(
    private readonly windowMs: number,
    private readonly bucketMs: number
  ) {}

  private pruneAndSum(key: string, now: number): { total: number; oldestBucketId: number | null; map: Map<number, number> } {
    let map = this.windows.get(key);
    if (!map) {
      map = new Map<number, number>();
      this.windows.set(key, map);
    }

    const cutoffMs = now - this.windowMs;
    let total = 0;
    let oldestBucketId: number | null = null;
    for (const [bucketId, count] of map.entries()) {
      const bucketEndMs = (bucketId + 1) * this.bucketMs;
      if (bucketEndMs <= cutoffMs) {
        map.delete(bucketId);
        continue;
      }
      total += count;
      if (oldestBucketId === null || bucketId < oldestBucketId) {
        oldestBucketId = bucketId;
      }
    }

    if (map.size === 0) {
      this.windows.delete(key);
    }

    return { total, oldestBucketId, map };
  }

  inspect(key: string, now: number): { total: number; retryAfterSeconds: number } {
    const { total, oldestBucketId } = this.pruneAndSum(key, now);
    if (oldestBucketId === null) {
      return { total: 0, retryAfterSeconds: 60 };
    }
    const expiresAtMs = (oldestBucketId + 1) * this.bucketMs + this.windowMs;
    const retryAfterSeconds = Math.max(1, Math.ceil((expiresAtMs - now) / 1000));
    return { total, retryAfterSeconds };
  }

  add(key: string, delta: number, now: number): void {
    if (delta <= 0) return;
    const { map } = this.pruneAndSum(key, now);
    if (!this.windows.has(key)) {
      this.windows.set(key, map);
    }
    const bucketId = Math.floor(now / this.bucketMs);
    map.set(bucketId, (map.get(bucketId) ?? 0) + delta);
  }
}

/**
 * Per-name rolling request-count and byte-volume quota for proxied
 * *.tinycloud.link relay traffic. Uses fixed time buckets so memory per active
 * name stays bounded.
 */
export class TunnelQuotaLimiter {
  readonly requestsPerHour: number;
  readonly bytesPerDay: number;
  private readonly reqCounter = new BucketedCounter(HOUR_MS, REQ_BUCKET_MS);
  private readonly byteCounter = new BucketedCounter(DAY_MS, BYTE_BUCKET_MS);

  constructor(opts: TunnelQuotaLimiterOptions = {}) {
    this.requestsPerHour = opts.requestsPerHour ?? DEFAULT_TUNNEL_NAME_REQ_LIMIT_PER_HOUR;
    this.bytesPerDay = opts.bytesPerDay ?? DEFAULT_TUNNEL_NAME_BYTES_LIMIT_PER_DAY;
  }

  checkAndConsumeRequest(name: string, requestBytes: number, now = Date.now()): TunnelQuotaCheckResult {
    const reqState = this.reqCounter.inspect(name, now);
    if (reqState.total + 1 > this.requestsPerHour) {
      return { allowed: false, reason: "requests", retryAfterSeconds: reqState.retryAfterSeconds };
    }

    const byteState = this.byteCounter.inspect(name, now);
    if (byteState.total + requestBytes > this.bytesPerDay) {
      return { allowed: false, reason: "bytes", retryAfterSeconds: byteState.retryAfterSeconds };
    }

    this.reqCounter.add(name, 1, now);
    this.byteCounter.add(name, requestBytes, now);
    return { allowed: true };
  }

  recordResponseBytes(name: string, responseBytes: number, now = Date.now()): TunnelQuotaCheckResult {
    const byteState = this.byteCounter.inspect(name, now);
    if (responseBytes > 0 && byteState.total + responseBytes > this.bytesPerDay) {
      this.byteCounter.add(name, responseBytes, now);
      return { allowed: false, reason: "bytes", retryAfterSeconds: byteState.retryAfterSeconds };
    }
    this.byteCounter.add(name, responseBytes, now);
    return { allowed: true };
  }
}
