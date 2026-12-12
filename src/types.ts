import type { AcmeIssuer } from "./acme.js";
import type { DnsProvider } from "./dns/provider.js";

export interface Env {
  DB: D1Database;
  TUNNEL_ROOMS: DurableObjectNamespace;
  ASSETS?: Fetcher;
  ADMIN_TOKEN?: string;
  API_HOSTNAME?: string;
  CLOUDFLARE_API_TOKEN?: string;
  CLOUDFLARE_ZONE_ID?: string;
  ACME_DIRECTORY_URL?: string;
  ACME_EMAIL?: string;
  GENERATED_NAMES_ONLY?: string;
  NAME_RELEASE_COOLDOWN_MS?: string;
  TUNNEL_MAX_BODY_BYTES?: string;
  EXTRA_TRUSTED_ISSUERS_JSON?: string;
}

export interface RuntimeDeps {
  dnsProvider?: DnsProvider;
  acmeIssuer?: AcmeIssuer;
  now?: () => number;
  fetch?: typeof fetch;
}
