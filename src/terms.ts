// tinycloud.link Terms of Service. Its SHA-256 hex digest is stored with each acceptance
// and named in the root delegation SIWE resource URI.

export const TOS_VERSION = "2026-12-11";

export const TOS_MARKDOWN = `# tinycloud.link Terms of Service

Version ${TOS_VERSION}

tinycloud.link provides local DNS names, TLS certificates, and HTTPS tunnel relay endpoints for TinyCloud nodes. By using tinycloud.link, you agree to these terms.

## Acceptable use

Do not use tinycloud.link for:

- malware, or anything that harms people's devices or data
- phishing, or collecting passwords, keys, or other credentials by deception
- impersonating a person, company, or service
- spam or unsolicited bulk traffic
- illegal content or activities
- harassing or threatening people
- probing, overloading, or interfering with other systems

## Your node and names are your responsibility

You and your node are responsible for all traffic, DNS names, and certificates managed under your account.

## Moderation and suspension

We may suspend an account, remove a name, or revoke delegations at any time when terms are violated. Account suspensions apply across all names and nodes linked to that account.

## Service terms

tinycloud.link is provided as-is, with no warranty.

## Changes

When these terms change, you will be asked to accept the new version before updating names, certificates, or tunnels.

## Contact

Report an issue or ask a question at https://feedback.tinycloud.xyz.
`;

let tosHashPromise: Promise<string> | null = null;

export function tosHash(): Promise<string> {
  if (!tosHashPromise) {
    tosHashPromise = crypto.subtle
      .digest("SHA-256", new TextEncoder().encode(TOS_MARKDOWN))
      .then((digest) => Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""));
  }
  return tosHashPromise;
}

export function tosResourceUri(hashHex: string): string {
  return `urn:tinycloud:link:terms:${TOS_VERSION}:sha256:${hashHex}`;
}

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function markdownToHtml(markdown: string): string {
  const out: string[] = [];
  let list: string[] | null = null;
  const inline = (text: string) =>
    escapeHtml(text).replace(/https:\/\/[a-z0-9./-]+[a-z0-9/]/gi, (href) => `<a href="${href}">${href}</a>`);
  for (const line of markdown.split("\n")) {
    if (line.startsWith("- ")) {
      if (!list) list = [];
      list.push(`<li>${inline(line.slice(2))}</li>`);
      continue;
    }
    if (list) {
      out.push(`<ul>${list.join("")}</ul>`);
      list = null;
    }
    if (line.startsWith("## ")) out.push(`<h2>${inline(line.slice(3))}</h2>`);
    else if (line.startsWith("# ")) out.push(`<h1>${inline(line.slice(2))}</h1>`);
    else if (line.trim()) out.push(`<p>${inline(line)}</p>`);
  }
  if (list) out.push(`<ul>${list.join("")}</ul>`);
  return out.join("\n");
}

export const LINK_PAGE_STYLE = `
    :root {
      --bg-page: #ffffff;
      --bg-panel: #fafbfc;
      --ink-primary: #111113;
      --ink-secondary: #565b64;
      --ink-muted: #7c8086;
      --ink-blue: #2f6ee8;
      --line-hero: #d7dce4;
      --line-card: #d0d6df;
      --line-soft: #eeeeef;
      --tile: #eef1ff;
      --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html { font-family: var(--font-sans); background: var(--bg-page); color: var(--ink-primary); -webkit-font-smoothing: antialiased; }
    body { min-height: 100vh; display: flex; flex-direction: column; align-items: center; padding: 40px 20px 48px; }
    a { color: var(--ink-blue); text-decoration: none; }
    a:hover { text-decoration: underline; }
    :focus-visible { outline: 2px solid var(--ink-blue); outline-offset: 2px; }
    [hidden] { display: none !important; }
    .shell { width: 100%; max-width: 560px; }
    .brand { display: flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 600; font-size: 15px; letter-spacing: -0.2px; color: var(--ink-primary); }
    .brand-mark { width: 30px; height: 30px; border-radius: 8px; background: var(--tile); color: var(--ink-blue); display: flex; align-items: center; justify-content: center; }
    .card { background: var(--bg-panel); border: 1px solid var(--line-hero); border-radius: 20px; box-shadow: 0 8px 22px rgba(17,17,19,0.05); overflow: hidden; }
    .card-body { padding: 28px; }
    h1 { font-size: 24px; line-height: 30px; font-weight: 600; letter-spacing: -0.6px; }
    h2 { font-size: 15px; line-height: 22px; font-weight: 600; margin-top: 22px; }
    p, li { font-size: 14px; line-height: 22px; color: var(--ink-secondary); }
    p { margin-top: 10px; }
    ul { margin-top: 8px; padding-left: 20px; }
    code, .mono { font-family: var(--font-mono); font-size: 12.5px; }
    .footer { margin-top: 18px; font-size: 12px; color: var(--ink-muted); text-align: center; }
`;

export function renderTermsHtml(hashHex: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Terms of Service · tinycloud.link</title>
  <link rel="alternate" type="text/markdown" href="/terms.md">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>${LINK_PAGE_STYLE}</style>
</head>
<body>
  <main class="shell">
    <a class="brand" href="/" aria-label="tinycloud.link home"><span class="brand-mark" aria-hidden="true"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span>tinycloud.link</a>
    <article class="card"><div class="card-body">
${markdownToHtml(TOS_MARKDOWN)}
    </div></article>
    <p class="footer">SHA-256 of this text: <span class="mono">${escapeHtml(hashHex)}</span> · <a href="/terms.md">plain text</a></p>
  </main>
</body>
</html>`;
}
