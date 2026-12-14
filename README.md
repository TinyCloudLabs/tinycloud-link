# tinycloud-link

The `tinycloud.link` control plane and HTTPS tunnel relay on Cloudflare Workers, Durable Objects, and D1.

`tinycloud-link` provides:

1. **Local LAN HTTPS (`*.local.tinycloud.link`)** — maps a node's claimed name to private-range LAN IPv4/IPv6 addresses (RFC 1918, RFC 6598, RFC 4193 ULA, link-local, loopback) and issues Let's Encrypt certificates via ACME DNS-01 using WebCrypto (`ECDSA P-256`) and Cloudflare DNS. The node generates its keypair and CSR locally; only the CSR is sent to the control plane.
2. **Remote HTTPS Tunnel Relay (`https://<name>.tinycloud.link`)** — proxies permitted TinyCloud node HTTP routes over a persistent WebSocket opened outbound by the node (`wss://api.tinycloud.link/v1/tunnel/:name`) into a per-name `TunnelRoom` Durable Object using the WebSocket Hibernation API.
3. **OpenKey + OpenCredentials + UCAN Authorization** — owners approve nodes through `/start` (accepting Terms of Service, proving an email credential via OpenCredentials on first onboarding, and signing an EIP-4361 SIWE ReCap delegation CACAO in OpenKey). Nodes authenticate API calls and tunnel upgrades using single-use nonces and compact UCANs bound to each request's method, path, and body SHA-256.

## Architecture

- **Cloudflare Worker (`src/worker.ts`)**
  - Control-plane hostnames (`tinycloud.link`, `api.tinycloud.link`, `localhost`, `127.0.0.1`, `*.workers.dev`, plus optional `API_HOSTNAME`) serve `/health`, `/terms`, `/terms.md`, `/start`, `/start/start.js`, `/start/openkey.js`, `/api/v1/*`, `/v1/*`, `/api/admin/*`, and WebSocket upgrades on `/v1/tunnel/:name`.
  - Single-label `<name>.tinycloud.link` hostnames route directly to the `TunnelRoom` Durable Object for `<name>` (enforcing the protocol route allow-list and per-name quotas) and never fall through to static assets.
- **Durable Objects (`src/tunnel/room.ts` — `TunnelRoom`)**
  - Uses Cloudflare's WebSocket Hibernation API (`acceptWebSocket`, `setWebSocketAutoResponse` for `"ping"`/`"pong"`, and `storage.setAlarm` for 5-second auth timeouts).
  - Authenticates nodes via a compact UCAN (`tinycloud.link/tunnel` on `names/<name>`, `CONNECT /v1/tunnel/<name>`), enforces newest-wins eviction (`4410`), strips `Cookie`/`Set-Cookie` and hop-by-hop headers, chunks bodies at 256 KiB (`1 MiB` max WS frame, `25 MiB` default max body), and enforces per-name hourly request (`10,000/hr`) and daily byte (`512 MiB/day`) quotas.
- **Cloudflare D1 (`src/schema.ts`, `migrations/0001_link_auth.sql`)**
  - Stores accounts, proven emails, plans (`free`: 5 names, `paid`: 50 names), ToS acceptances, root delegations (CACAO + CID), single-use start requests and nonces, claimed names, 7-day release cooldowns, takedowns, rate-limit events (`30/day` name updates, `5/day` certificates), and the ACME P-256 account JWK (`acme_accounts`).

## Endpoints

### Public & Onboarding

- `GET /health` -> `{ ok: true }`
- `GET /terms`, `GET /terms.md` -> Terms of Service (`TOS_VERSION = "2026-12-11"`)
- `GET /start?node=<did:key>&req=<startRequest>[&name=<label>][&days=<1-3650>][&renew=1]` -> OpenKey approval UI
- `GET /start/start.js` -> bundled `/start` client script
- `GET /start/openkey.js` -> bundled OpenKey + OpenCredentials module served from Workers Static Assets
- `POST /api/v1/onboarding/prepare` -> prepares a SIWE ReCap delegation for OpenKey signing
- `POST /api/v1/onboarding/complete` -> verifies EIP-191 signature, stores CACAO delegation and account state
- `GET /api/v1/nodes/:did/delegation` -> returns the node's latest live delegation or `404 delegation_pending`
- `DELETE /api/v1/nodes/:did/delegation` -> UCAN-signed self-revocation (`tinycloud.link/delete`) and immediate tunnel disconnect
- `GET /api/v1/delegations/:cid` -> returns delegation details and `revokedAt`
- `POST /api/v1/nonce` -> issues a single-use nonce (`Authorization: Bearer <tinycloud.link.nonce-request/v1>`)

### Names, Certificates & Tunnels

- `GET /v1/names/:name` -> returns `{ name, subject, lanIps, updatedAt }` when active (`404` otherwise)
- `PUT /v1/names/:name` -> UCAN-signed (`tinycloud.link/claim`) claim or LAN IP update; updates Cloudflare A/AAAA records for `<name>.local.tinycloud.link`
- `DELETE /v1/names/:name` -> UCAN-signed (`tinycloud.link/delete`) release; removes DNS records, enters 7-day release cooldown, and disconnects any active tunnel
- `POST /v1/certs/:name` -> UCAN-signed (`tinycloud.link/cert`) ACME DNS-01 issuance for `<name>.local.tinycloud.link`
- `GET /v1/tunnel/:name` (`Upgrade: websocket`) -> upgrades into the `TunnelRoom` Durable Object

### Operator Admin (`/api/admin/*`)

Authorized by `ADMIN_TOKEN` (>= 32 chars) via `scripts/admin.mjs`:

```bash
ADMIN_TOKEN=... node scripts/admin.mjs ban --email user@example.com --reason "..."
ADMIN_TOKEN=... node scripts/admin.mjs ban --did did:pkh:eip155:1:0x... --reason "..."
ADMIN_TOKEN=... node scripts/admin.mjs unban --email user@example.com
ADMIN_TOKEN=... node scripts/admin.mjs revoke --did <node did:key | account did:pkh> | --cid <cid>
ADMIN_TOKEN=... node scripts/admin.mjs takedown <name> --reason "..."
ADMIN_TOKEN=... node scripts/admin.mjs restore <name>
ADMIN_TOKEN=... node scripts/admin.mjs plan --did did:pkh:eip155:1:0x... --plan free|paid
ADMIN_TOKEN=... node scripts/admin.mjs info <name>
```

## Development & Verification

```bash
npm install
npm run build:start
npm run typecheck
npm test
npm run build
```

All tests run locally in-process against an in-memory `node:sqlite` D1 adapter, in-memory `TunnelRoom` Durable Objects, an in-memory DNS provider, and a mock WebCrypto ACME server — no network calls or Cloudflare credentials are required.

## Deployment

1. Create a D1 database and apply migrations:
   ```bash
   wrangler d1 migrations apply tinycloud-link-db --remote
   ```
2. Configure Worker secrets (never commit real IDs or tokens to `wrangler.toml`):
   - `ADMIN_TOKEN` (>= 32 characters)
   - `CLOUDFLARE_API_TOKEN` (DNS edit permission on the `tinycloud.link` zone)
   - `CLOUDFLARE_ZONE_ID`
   - Optional vars: `ACME_DIRECTORY_URL`, `ACME_EMAIL`, `API_HOSTNAME`, `GENERATED_NAMES_ONLY`, `NAME_RELEASE_COOLDOWN_MS`, `TUNNEL_MAX_BODY_BYTES`
3. Build and deploy using a local deploy config (`wrangler.deploy.toml`, gitignored) or `--config`:
   ```bash
   npm run build:start
   wrangler deploy --config wrangler.deploy.toml
   ```
4. Configure Cloudflare DNS & Worker routes for `tinycloud.link`:
   - Proxied wildcard route `*.tinycloud.link/*` and `tinycloud.link/*` pointing to the Worker.
