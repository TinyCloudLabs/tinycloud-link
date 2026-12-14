// GET /start?node=<did:key>&req=<startRequest>[&name=<label>][&days=<1-3650>][&renew=1]
// Renders the plain-language approval page (no raw SIWE payload box; OpenKey presents the
// human-readable grant summary during signing).

import { nodeCode } from "./node-code.js";
import { DEFAULT_DELEGATION_DAYS, clampDelegationDays, isNodeDid } from "./root-delegation.js";
import { LINK_PAGE_STYLE, TOS_VERSION } from "./terms.js";

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function scriptJson(value: unknown): string {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
}

const START_STYLE = `
    .lede { margin-top: 8px; }
    .steps { display: flex; gap: 6px; margin: 0 0 10px; padding: 0; list-style: none; }
    .steps li { flex: 1; font-size: 12px; color: var(--ink-muted); padding-top: 8px; border-top: 3px solid var(--line-soft); }
    .steps li.done { color: var(--ink-secondary); border-top-color: var(--ink-secondary); }
    .steps li.current { color: var(--ink-primary); font-weight: 600; border-top-color: var(--ink-primary); }
    .step-label { margin: 0 0 4px; font-size: 12.5px; font-weight: 600; color: var(--ink-secondary); }
    .row { display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; border-top: 1px solid var(--line-soft); font-size: 13px; }
    .row:first-of-type { border-top: 0; }
    .row .k { color: var(--ink-muted); white-space: nowrap; }
    .row .v { font-family: var(--font-mono); font-size: 12px; color: var(--ink-primary); text-align: right; word-break: break-all; }
    .code { font-family: var(--font-mono); font-size: 18px; letter-spacing: 1px; color: var(--ink-primary); }
    .facts { margin-top: 18px; padding: 4px 14px; border: 1px solid var(--line-card); border-radius: 12px; background: var(--bg-page); }
    .check { display: flex; gap: 10px; align-items: flex-start; margin-top: 18px; font-size: 14px; line-height: 22px; color: var(--ink-primary); }
    .check input { margin-top: 4px; width: 16px; height: 16px; }
    button { font: inherit; font-size: 14px; font-weight: 600; border-radius: 10px; padding: 11px 16px; border: 1px solid var(--ink-primary); background: var(--ink-primary); color: #fff; cursor: pointer; }
    button.secondary { background: var(--bg-page); color: var(--ink-primary); border-color: var(--line-card); font-weight: 500; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
    form { display: flex; gap: 8px; margin-top: 12px; }
    input[type=email], input[type=text] { flex: 1; font: inherit; font-size: 14px; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--line-card); background: var(--bg-page); }
    .status { margin-top: 16px; font-size: 13px; color: var(--ink-secondary); }
    .error { margin-top: 16px; font-size: 13px; color: #b42318; }
    .note { margin-top: 16px; font-size: 12.5px; color: var(--ink-muted); }
`;

function page(title: string, body: string, extraHead = ""): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex">
  <title>${escapeHtml(title)}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>${LINK_PAGE_STYLE}${START_STYLE}</style>
${extraHead}
</head>
<body>
  <main class="shell">
    <a class="brand" href="/" aria-label="tinycloud.link home"><span class="brand-mark" aria-hidden="true"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span>tinycloud.link</a>
    <article class="card"><div class="card-body">
${body}
    </div></article>
    <p class="footer"><a href="/terms">Terms of Service</a> · <a href="https://feedback.tinycloud.xyz">Feedback</a></p>
  </main>
</body>
</html>`;
}

export interface StartPageInput {
  nodeDid: string;
  startRequest: string;
  startRequestState: { ok: boolean; reason?: string };
  name?: string | null;
  days?: string | number | null;
  renew?: boolean;
  tosHash: string;
  pinnedIssuers: unknown[];
}

export function renderStartHtml({
  nodeDid,
  startRequest,
  startRequestState,
  name,
  days,
  renew = false,
  tosHash,
  pinnedIssuers,
}: StartPageInput): string {
  if (!isNodeDid(nodeDid) || !startRequestState || (!startRequestState.ok && startRequestState.reason !== "expired")) {
    return page(
      "Approve your node · tinycloud.link",
      `      <h1>This link is incomplete</h1>
      <p class="lede">Open the start link exactly as your node printed it, or generate a new one from your node. A start link is signed by your node's key and looks like <code>https://tinycloud.link/start?node=did:key:…&amp;req=…</code>.</p>`
    );
  }
  if (!startRequestState.ok) {
    return page(
      "Approve your node · tinycloud.link",
      `      <h1>This link has expired</h1>
      <p class="lede">Start links work for 15 minutes. Generate a fresh start link from your node and open it again.</p>`
    );
  }

  const lifetime = clampDelegationDays(days ?? DEFAULT_DELEGATION_DAYS);
  const cleanName = typeof name === "string" ? name.toLowerCase().trim() : "";
  const nameNote =
    /^[a-z0-9]([a-z0-9-]{1,30}[a-z0-9])?$/.test(cleanName) && !cleanName.startsWith("xn--")
      ? cleanName
      : null;

  const config = { nodeDid, startRequest, days: lifetime, tosVersion: TOS_VERSION, tosHash, pinnedIssuers };
  const heading = renew
    ? "Renew your node's tinycloud.link approval"
    : "Let your node manage tinycloud.link";

  const body = `      <section id="step-start">
      <h1>${heading}</h1>
      <p class="lede">Your node asked to manage local DNS names, TLS certificates, and HTTPS tunnels on tinycloud.link under your account.</p>
      <div class="facts">
        <div class="row"><span class="k">Node code</span><span class="code">${escapeHtml(nodeCode(nodeDid))}</span></div>
        <div class="row"><span class="k">Node key</span><span class="v">${escapeHtml(nodeDid)}</span></div>
        ${nameNote ? `<div class="row"><span class="k">Planned name</span><span class="v">${escapeHtml(nameNote)}</span></div>` : ""}
        <div class="row"><span class="k">Allowed</span><span class="v">claim names, request TLS certs, open tunnels, and delete names</span></div>
        <div class="row"><span class="k">For</span><span class="v">${lifetime} days</span></div>
        <div class="row" id="account-row" hidden><span class="k">Your account</span><span class="v" id="account"></span></div>
      </div>
      <p class="note">Continue only if the node code matches the code shown by your node. OpenKey displays this grant in plain words when you approve.</p>
      <label class="check"><input type="checkbox" id="tos"> <span>I accept the <a href="/terms" target="_blank" rel="noopener">tinycloud.link Terms of Service</a> (version ${escapeHtml(TOS_VERSION)}).</span></label>
      <div class="actions"><button type="button" id="continue" disabled>Continue with OpenKey</button></div>
      </section>
      <section id="step-email" hidden>
      <ol class="steps" id="email-steps" aria-label="Progress"><li class="current" aria-current="step">1. Email</li><li>2. Code</li><li>3. Approve</li></ol>
      <p class="step-label" id="email-step-label">Step 1 of 3 · Enter your email</p>
      <h1>Prove your email</h1>
      <p class="lede">The first time, tinycloud.link needs an email address bound to your account. It is kept private.</p>
      <form id="email-form"><input type="email" id="email" placeholder="you@example.com" autocomplete="email" required><button type="submit">Email me a code</button></form>
      <form id="code-form" hidden><input type="text" id="code" inputmode="numeric" autocomplete="one-time-code" placeholder="8-digit code" aria-label="Code sent to your email"><button type="submit">Verify</button></form>
      <p class="note" id="code-hint">The code goes to <span id="code-email">your inbox</span>.</p>
      <p class="note" id="save-note" hidden>The proof is saved in your TinyCloud, so next time you skip this step.</p>
      </section>
      <p class="status" id="status" role="status" hidden></p>
      <p class="error" id="error" role="alert" hidden></p>
      <section id="step-done" hidden>
      <h1>Your node is approved</h1>
      <p class="lede">Return to your node. It picks up the delegation automatically.</p>
      <div class="facts">
        <div class="row"><span class="k">Node code</span><span class="code">${escapeHtml(nodeCode(nodeDid))}</span></div>
        <div class="row"><span class="k">Account</span><span class="v" id="done-account"></span></div>
        <div class="row"><span class="k">Until</span><span class="v" id="done-expires"></span></div>
        <div class="row" id="done-proof-row" hidden><span class="k">Email proof</span><span class="v" id="done-proof"></span></div>
      </div>
      <p class="note">To end access early, revoke the delegation from your node or contact <a href="https://feedback.tinycloud.xyz">feedback.tinycloud.xyz</a>.</p>
      </section>`;

  return page(
    "Approve your node · tinycloud.link",
    body,
    `  <script type="application/json" id="start-config">${scriptJson(config)}</script>
  <script type="module" src="/start/start.js" defer></script>`
  );
}

export function applyStartPageSecurityHeaders(headers: Headers): void {
  headers.set("Cache-Control", "no-store");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  headers.set("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  headers.set(
    "Content-Security-Policy",
    [
      "default-src 'none'",
      "script-src 'self' 'wasm-unsafe-eval'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "img-src 'self' data:",
      "font-src 'self' https://fonts.gstatic.com",
      "connect-src 'self' https://witness.credentials.org https://credentials.org https://openkey.so https://api.openkey.so https://*.tinycloud.xyz",
      "frame-src https://openkey.so",
      "frame-ancestors 'none'",
      "form-action 'self'",
      "base-uri 'none'",
    ].join("; ")
  );
}
