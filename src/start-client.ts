// Browser script for https://tinycloud.link/start. Bundled into src/start-bundle.ts by scripts/build-start.mjs.
// Lazy-loads /start/openkey.js only after the user clicks Continue with OpenKey.

interface StartConfig {
  nodeDid: string;
  startRequest: string;
  days: number;
  tosVersion: string;
  tosHash: string;
  pinnedIssuers: unknown[];
}

interface OpenKeyModule {
  connectOpenKey(): Promise<{ accountDid: string; address: string; openkey: unknown; auth: unknown }>;
  openCredentialStore(session: unknown, pinnedIssuers: unknown[]): Promise<unknown | null>;
  findSavedEmail(session: unknown, store: unknown): Promise<{ email: string; sdJwt: string } | null>;
  requestEmailCode(session: unknown, email: string): Promise<unknown>;
  completeEmailCode(
    session: unknown,
    pending: unknown,
    code: string
  ): Promise<{ sdJwt?: string; emailProof?: unknown }>;
  saveEmailProof(session: unknown, store: unknown, sdJwt: string): Promise<boolean>;
  signDelegation(session: unknown, message: string): Promise<string>;
}

const config = JSON.parse(document.getElementById("start-config")!.textContent || "{}") as StartConfig;
const $ = (id: string) => document.getElementById(id);

let openkeyModule: Promise<OpenKeyModule> | null = null;
let session: { accountDid: string; address: string; openkey: unknown; auth: unknown } | null = null;
let pendingCode: unknown = null;
let pendingProof: { sdJwt?: string; emailProof?: unknown } | null = null;
let store: unknown = null;
let proofNote = "";
let busy = false;

function loadOpenKeyModule(): Promise<OpenKeyModule> {
  if (!openkeyModule) {
    const url = "/start/openkey.js";
    openkeyModule = import(url) as Promise<OpenKeyModule>;
  }
  return openkeyModule;
}

function show(id: string, visible = true): void {
  const el = $(id);
  if (el) el.hidden = !visible;
}

function setStatus(text: string): void {
  const el = $("status");
  if (el) el.textContent = text || "";
  show("status", Boolean(text));
}

function setError(text: string): void {
  const el = $("error");
  if (el) el.textContent = text || "";
  show("error", Boolean(text));
}

function setBusy(value: boolean): void {
  busy = value;
  const tos = $("tos") as HTMLInputElement | null;
  for (const el of document.querySelectorAll("button")) {
    el.disabled = value || (el.id === "continue" && !tos?.checked);
  }
}

function describeError(err: unknown): string {
  const e = err as { code?: string; message?: string; status?: number } | undefined;
  const code = e?.code || "";
  const text = String(e?.message || "");
  if (code === "USER_REJECTED" || /cancel|rejected|denied|closed/i.test(text)) {
    return "The request was canceled in OpenKey. Click the button to try again.";
  }
  if (code === "PROOF_REJECTED" || code === "CODE_REJECTED") {
    return "That code didn't match. Check the 8 digits and try again.";
  }
  if (
    code === "CHALLENGE_EXPIRED" ||
    code === "REQUEST_EXPIRED" ||
    code === "SESSION_EXPIRED" ||
    code === "CODE_ATTEMPTS_EXHAUSTED"
  ) {
    return "That code can no longer be used. Send a new code.";
  }
  if (code === "RATE_LIMITED" || e?.status === 429) return "Too many attempts. Wait a minute and try again.";
  if (/Failed to fetch|NetworkError|Load failed/i.test(text)) {
    return "Could not reach the network. Check your connection and try again.";
  }
  return text || "Something went wrong. Try again.";
}

async function api<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string } & T;
  if (!res.ok) {
    const err = new Error(data.message || `Request failed (${res.status}).`) as Error & {
      code?: string;
      status?: number;
    };
    err.code = data.error;
    err.status = res.status;
    throw err;
  }
  return data;
}

async function step(fn: () => Promise<void>): Promise<void> {
  if (busy) return;
  setError("");
  setBusy(true);
  try {
    await fn();
  } catch (err) {
    setStatus("");
    setError(describeError(err));
  } finally {
    setBusy(false);
  }
}

async function ensureSession() {
  if (session) return session;
  setStatus("Opening OpenKey…");
  const mod = await loadOpenKeyModule();
  session = await mod.connectOpenKey();
  const accountEl = $("account");
  if (accountEl) accountEl.textContent = session.accountDid;
  show("account-row");
  return session;
}

const EMAIL_STEP_LABELS = ["Enter your email", "Enter the code from your email", "Approve in OpenKey"];

function setEmailStep(n: number): void {
  const label = $("email-step-label");
  if (label) label.textContent = `Step ${n} of 3 · ${EMAIL_STEP_LABELS[n - 1]}`;
  $("email-steps")?.querySelectorAll("li").forEach((li, i) => {
    li.className = i + 1 < n ? "done" : i + 1 === n ? "current" : "";
    if (i + 1 === n) li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
  });
}

function showEmailStep(): void {
  setEmailStep(1);
  show("save-note", Boolean(store));
  setStatus("");
  show("step-start", false);
  show("step-email");
}

async function prepareAndSign(proof?: { sdJwt?: string; emailProof?: unknown }): Promise<void> {
  if (proof) setEmailStep(3);
  setStatus("Preparing your approval…");
  const prepared = await api<{ id: string; message: string }>("/api/v1/onboarding/prepare", {
    rootDid: session!.accountDid,
    nodeDid: config.nodeDid,
    startRequest: config.startRequest,
    tosAccepted: true,
    tosVersion: config.tosVersion,
    tosHash: config.tosHash,
    days: config.days,
    ...(proof || {}),
  });
  setStatus("Approve in OpenKey: check the node code, accept the terms and approve your node.");
  const mod = await loadOpenKeyModule();
  const signature = await mod.signDelegation(session, prepared.message);
  setStatus("Saving…");
  let done: { rootDid: string; expiresAt: string };
  try {
    done = await api<{ rootDid: string; expiresAt: string }>("/api/v1/onboarding/complete", {
      id: prepared.id,
      signature,
    });
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code;
    if (code === "email_required" && !proof) {
      showEmailStep();
      return;
    }
    throw err;
  }
  setStatus("");
  show("step-start", false);
  show("step-email", false);
  const doneAccount = $("done-account");
  const doneExpires = $("done-expires");
  const doneProof = $("done-proof");
  if (doneAccount) doneAccount.textContent = done.rootDid;
  if (doneExpires) doneExpires.textContent = new Date(done.expiresAt).toUTCString();
  if (doneProof) doneProof.textContent = proofNote;
  show("done-proof-row", Boolean(proofNote));
  show("step-done");
}

$("tos")?.addEventListener("change", () => setBusy(false));

$("continue")?.addEventListener("click", () =>
  step(async () => {
    const tos = $("tos") as HTMLInputElement | null;
    if (!tos?.checked) throw new Error("Accept the Terms of Service to continue.");
    const activeSession = await ensureSession();
    const mod = await loadOpenKeyModule();
    setStatus("Looking for a saved email proof in your TinyCloud…");
    try {
      store = await mod.openCredentialStore(activeSession, config.pinnedIssuers || []);
    } catch (err: unknown) {
      console.warn("[tinycloud.link start] credentials store unavailable:", (err as { code?: string })?.code || err);
      store = null;
    }
    if (!store) {
      await prepareAndSign();
      return;
    }
    const saved = await mod.findSavedEmail(activeSession, store);
    if (!saved) {
      showEmailStep();
      return;
    }
    proofNote = `Used the one saved in your TinyCloud (${saved.email})`;
    try {
      await prepareAndSign({ sdJwt: saved.sdJwt });
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      if (
        code !== "invalid_email_credential" &&
        code !== "email_credential_wrong_account" &&
        code !== "email_credential_expired"
      ) {
        throw err;
      }
      proofNote = "";
      showEmailStep();
    }
  })
);

$("email-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  step(async () => {
    const emailInput = $("email") as HTMLInputElement | null;
    const email = (emailInput?.value || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Enter a valid email address.");
    const activeSession = await ensureSession();
    setStatus("Sending a code…");
    const mod = await loadOpenKeyModule();
    pendingCode = await mod.requestEmailCode(activeSession, email);
    pendingProof = null;
    const codeBtn = $("code-form")?.querySelector("button");
    if (codeBtn) codeBtn.textContent = "Verify";
    const codeEmail = $("code-email");
    if (codeEmail) codeEmail.textContent = email;
    show("code-form");
    setEmailStep(2);
    setStatus("Check your inbox for an 8-digit code.");
    ($("code") as HTMLInputElement | null)?.focus();
  });
});

$("code-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  step(async () => {
    if (!pendingProof) {
      const codeInput = $("code") as HTMLInputElement | null;
      const code = (codeInput?.value || "").replace(/\s+/g, "");
      if (!/^\d{8}$/.test(code)) throw new Error("Enter the 8-digit code from the email.");
      if (!pendingCode) throw new Error("Send a code first.");
      setStatus("Checking the code…");
      const mod = await loadOpenKeyModule();
      pendingProof = await mod.completeEmailCode(session, pendingCode, code);
      pendingCode = null;
      if (store && pendingProof.sdJwt) {
        setStatus("Saving the email proof to your TinyCloud…");
        proofNote = (await mod.saveEmailProof(session, store, pendingProof.sdJwt))
          ? "Saved in your TinyCloud for next time"
          : "";
      }
    }
    try {
      await prepareAndSign(pendingProof);
      pendingProof = null;
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string };
      if (e?.code !== "USER_REJECTED" && !/cancel|rejected|denied|closed/i.test(String(e?.message || ""))) {
        pendingProof = null;
      } else {
        const codeBtn = $("code-form")?.querySelector("button");
        if (codeBtn) codeBtn.textContent = "Approve in OpenKey";
      }
      throw err;
    }
  });
});

setBusy(false);
