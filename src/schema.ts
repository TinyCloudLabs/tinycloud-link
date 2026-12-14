// D1 schema for tinycloud.link. Mirrored byte-for-byte by migrations/0001_link_auth.sql.
// Every statement is idempotent so repeated execution is safe.

export const LINK_SCHEMA: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS accounts (
  root_did TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  email_credential_id TEXT NOT NULL,
  tos_version TEXT NOT NULL,
  tos_hash TEXT NOT NULL,
  accepted_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS accounts_email ON accounts (email)`,
  `CREATE TABLE IF NOT EXISTS account_emails (
  root_did TEXT NOT NULL,
  email TEXT NOT NULL,
  email_credential_id TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (root_did, email)
)`,
  `CREATE INDEX IF NOT EXISTS account_emails_email ON account_emails (email)`,
  `CREATE TABLE IF NOT EXISTS account_plans (
  root_did TEXT PRIMARY KEY,
  plan TEXT NOT NULL DEFAULT 'free',
  updated_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS tos_acceptances (
  root_did TEXT NOT NULL,
  tos_version TEXT NOT NULL,
  tos_hash TEXT NOT NULL,
  delegation_cid TEXT NOT NULL,
  accepted_at TEXT NOT NULL,
  PRIMARY KEY (root_did, delegation_cid)
)`,
  `CREATE TABLE IF NOT EXISTS node_delegations (
  cid TEXT PRIMARY KEY,
  root_did TEXT NOT NULL,
  node_did TEXT NOT NULL,
  cacao TEXT NOT NULL,
  siwe_message TEXT NOT NULL,
  signature TEXT NOT NULL,
  attenuation_json TEXT NOT NULL,
  tos_version TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
)`,
  `CREATE INDEX IF NOT EXISTS node_delegations_node ON node_delegations (node_did, expires_at)`,
  `CREATE INDEX IF NOT EXISTS node_delegations_root ON node_delegations (root_did)`,
  `CREATE TABLE IF NOT EXISTS start_requests (
  id TEXT PRIMARY KEY,
  node_did TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT,
  delegation_cid TEXT
)`,
  `CREATE INDEX IF NOT EXISTS start_requests_node ON start_requests (node_did, expires_at)`,
  `CREATE TABLE IF NOT EXISTS onboarding_requests (
  id TEXT PRIMARY KEY,
  root_did TEXT NOT NULL,
  node_did TEXT NOT NULL,
  email TEXT,
  email_credential_id TEXT,
  tos_version TEXT NOT NULL,
  tos_hash TEXT NOT NULL,
  siwe_message TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS onboarding_requests_node ON onboarding_requests (node_did, expires_at)`,
  `CREATE TABLE IF NOT EXISTS nonce_requests (
  id TEXT PRIMARY KEY,
  node_did TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS nonce_requests_node ON nonce_requests (node_did, created_at)`,
  `CREATE TABLE IF NOT EXISTS api_nonces (
  nonce TEXT PRIMARY KEY,
  node_did TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS api_nonces_node ON api_nonces (node_did, expires_at)`,
  `CREATE TABLE IF NOT EXISTS banned_emails (
  email TEXT PRIMARY KEY,
  reason TEXT,
  created_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS banned_dids (
  did TEXT PRIMARY KEY,
  reason TEXT,
  created_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS ban_cascades (
  email TEXT PRIMARY KEY,
  source_did TEXT NOT NULL,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS ban_cascades_source ON ban_cascades (source_did)`,
  `CREATE TABLE IF NOT EXISTS link_names (
  name TEXT PRIMARY KEY,
  root_did TEXT NOT NULL,
  node_did TEXT NOT NULL,
  lan_ips_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS link_names_root ON link_names (root_did)`,
  `CREATE INDEX IF NOT EXISTS link_names_node ON link_names (node_did)`,
  `CREATE TABLE IF NOT EXISTS released_names (
  name TEXT PRIMARY KEY,
  previous_root_did TEXT NOT NULL,
  released_at TEXT NOT NULL,
  cooldown_until TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS name_takedowns (
  name TEXT PRIMARY KEY,
  reason TEXT,
  created_at TEXT NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS rate_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  created_at TEXT NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS rate_events_kind_key_created ON rate_events (kind, key, created_at)`,
  `CREATE TABLE IF NOT EXISTS acme_accounts (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  directory_url TEXT NOT NULL,
  account_url TEXT NOT NULL,
  jwk_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`
];

export function schemaMigrationSql(): string {
  return `-- tinycloud.link D1 schema. Generated from src/schema.ts; keep them identical.\n${LINK_SCHEMA.map((s) => `${s};`).join("\n\n")}\n`;
}
