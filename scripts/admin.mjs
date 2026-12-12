#!/usr/bin/env node
// OPERATOR ONLY. Moderation for tinycloud.link, authorised by the ADMIN_TOKEN Worker secret.
// The token is read from the ADMIN_TOKEN environment variable and is never printed.
//
//   ADMIN_TOKEN=... node scripts/admin.mjs ban --email someone@example.com [--reason "..."]
//   ADMIN_TOKEN=... node scripts/admin.mjs ban --did did:pkh:eip155:1:0x... [--reason "..."]
//   ADMIN_TOKEN=... node scripts/admin.mjs unban --email someone@example.com | --did <did>
//   ADMIN_TOKEN=... node scripts/admin.mjs takedown <name> [--reason "..."]
//   ADMIN_TOKEN=... node scripts/admin.mjs restore <name>
//   ADMIN_TOKEN=... node scripts/admin.mjs info <name>
//   ADMIN_TOKEN=... node scripts/admin.mjs revoke --did <node did:key | account did:pkh> | --cid <cid>
//   ADMIN_TOKEN=... node scripts/admin.mjs plan --did did:pkh:eip155:1:0x... --plan free|paid

const ORIGIN = (process.env.TINYCLOUD_LINK_ORIGIN || "https://api.tinycloud.link").replace(/\/+$/, "");
const USAGE = `Usage:
  node scripts/admin.mjs ban --email <email> | --did <did> [--reason <text>]
  node scripts/admin.mjs unban --email <email> | --did <did>
  node scripts/admin.mjs takedown <name> [--reason <text>]
  node scripts/admin.mjs restore <name>
  node scripts/admin.mjs info <name>
  node scripts/admin.mjs revoke --did <did> | --cid <cid>
  node scripts/admin.mjs plan --did <account did:pkh> --plan free|paid
ADMIN_TOKEN must be set in the environment.`;

function fail(message) {
  console.error(`Error: ${message}`);
  process.exit(1);
}

function parse(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      if (i + 1 >= argv.length) fail(`${argv[i]} needs a value.\n${USAGE}`);
      flags[argv[i].slice(2)] = argv[++i];
    } else {
      positional.push(argv[i]);
    }
  }
  return { positional, flags };
}

const token = process.env.ADMIN_TOKEN || "";
const [command, ...rest] = process.argv.slice(2);
if (!command || command === "help" || command === "--help") {
  console.log(USAGE);
  process.exit(0);
}
if (token.length < 32) fail("Set ADMIN_TOKEN (the Worker secret, at least 32 characters) in the environment.");
const { positional, flags } = parse(rest);

let method = "POST";
let path;
let body;
switch (command) {
  case "ban":
  case "unban": {
    if (Boolean(flags.email) === Boolean(flags.did)) fail(`Give exactly one of --email or --did.\n${USAGE}`);
    path = `/api/admin/${command}`;
    body = flags.email ? { email: flags.email } : { did: flags.did };
    if (command === "ban" && flags.reason) body.reason = flags.reason;
    break;
  }
  case "takedown":
  case "restore": {
    if (!positional[0]) fail(`Give the name.\n${USAGE}`);
    path = `/api/admin/${command}`;
    body = { name: positional[0].toLowerCase().replace(/\.(?:local\.)?tinycloud\.link$/, "") };
    if (command === "takedown" && flags.reason) body.reason = flags.reason;
    break;
  }
  case "revoke": {
    if (Boolean(flags.cid) === Boolean(flags.did)) fail(`Give exactly one of --did or --cid.\n${USAGE}`);
    path = "/api/admin/revoke";
    body = flags.cid ? { cid: flags.cid } : { did: flags.did };
    break;
  }
  case "plan": {
    if (!flags.did || !["free", "paid"].includes(flags.plan)) fail(`Give --did <account> and --plan free|paid.\n${USAGE}`);
    path = "/api/admin/plan";
    body = { did: flags.did, plan: flags.plan };
    break;
  }
  case "info": {
    if (!positional[0]) fail(`Give the name.\n${USAGE}`);
    method = "GET";
    path = `/api/admin/name/${encodeURIComponent(positional[0].toLowerCase().replace(/\.(?:local\.)?tinycloud\.link$/, ""))}`;
    break;
  }
  default:
    fail(`Unknown command "${command}".\n${USAGE}`);
}

let res;
try {
  res = await fetch(`${ORIGIN}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
} catch (err) {
  fail(`Could not reach ${ORIGIN}: ${err?.cause?.code || err?.message || "network error"}`);
}
const text = await res.text();
let data;
try {
  data = JSON.parse(text);
} catch {
  data = { status: res.status, body: text.slice(0, 500) };
}
console.log(JSON.stringify(data, null, 2));
if (!res.ok) process.exit(1);
