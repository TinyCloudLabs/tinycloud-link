import assert from "node:assert/strict";
import test from "node:test";
import { CLOUDFLARE_DOH_URL, GOOGLE_DOH_URL, waitForTxtPropagation } from "./dns/propagation.js";

const RECORD_NAME = "_acme-challenge.example.local.tinycloud.link";
const EXPECTED_VALUE = "expected-value";

function fakeClock() {
  let time = 0;
  return {
    now: () => time,
    sleep: async (ms: number) => {
      time += ms;
    },
  };
}

function dohJson(values: string[]) {
  return new Response(
    JSON.stringify({
      Status: 0,
      Answer: values.map((v) => ({ name: `${RECORD_NAME}.`, type: 16, TTL: 60, data: `"${v}"` })),
    }),
    { status: 200, headers: { "Content-Type": "application/dns-json" } }
  );
}

test("resolves on the first poll when Google DoH already shows the TXT value", async () => {
  const clock = fakeClock();
  let secondaryCalls = 0;

  await waitForTxtPropagation(RECORD_NAME, EXPECTED_VALUE, {
    fetch: (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith(GOOGLE_DOH_URL)) {
        secondaryCalls += 1;
        return dohJson([EXPECTED_VALUE]);
      }
      return dohJson([]);
    }) as typeof fetch,
    initialDelayMs: 5000,
    pollIntervalMs: 2000,
    timeoutMs: 90000,
    now: clock.now,
    sleep: clock.sleep,
  });

  assert.equal(secondaryCalls, 1);
});

test("resolves once Cloudflare DoH has shown the TXT value for the full grace period", async () => {
  const clock = fakeClock();
  let primaryCalls = 0;

  await waitForTxtPropagation(RECORD_NAME, EXPECTED_VALUE, {
    fetch: (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith(CLOUDFLARE_DOH_URL)) {
        primaryCalls += 1;
        return dohJson([EXPECTED_VALUE]);
      }
      return dohJson([]);
    }) as typeof fetch,
    initialDelayMs: 5000,
    pollIntervalMs: 2000,
    graceMs: 6000,
    timeoutMs: 90000,
    now: clock.now,
    sleep: clock.sleep,
  });

  assert.equal(primaryCalls, 4);
});

test("parses multi-segment quoted TXT data returned by DoH", async () => {
  const clock = fakeClock();
  const part1 = "first-half-";
  const part2 = "second-half";

  await waitForTxtPropagation(RECORD_NAME, `${part1}${part2}`, {
    fetch: (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith(GOOGLE_DOH_URL)) {
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [{ type: 16, data: `"${part1}" "${part2}"` }],
          }),
          { status: 200 }
        );
      }
      return dohJson([]);
    }) as typeof fetch,
    initialDelayMs: 0,
    now: clock.now,
    sleep: clock.sleep,
  });
});

test("times out when the TXT value never becomes visible via DoH", async () => {
  const clock = fakeClock();

  await assert.rejects(
    () =>
      waitForTxtPropagation(RECORD_NAME, EXPECTED_VALUE, {
        fetch: (async () => dohJson([])) as typeof fetch,
        initialDelayMs: 1000,
        pollIntervalMs: 1000,
        timeoutMs: 5000,
        now: clock.now,
        sleep: clock.sleep,
      }),
    new RegExp(`timed out after 5000ms waiting for ${RECORD_NAME.replace(/\./g, "\\.")}`)
  );
});

test("treats a hung DoH request as not-visible rather than hanging", async () => {
  const clock = fakeClock();

  await assert.rejects(
    () =>
      waitForTxtPropagation(RECORD_NAME, EXPECTED_VALUE, {
        fetch: (() => new Promise<Response>(() => {})) as typeof fetch,
        initialDelayMs: 0,
        pollIntervalMs: 10,
        timeoutMs: 50,
        queryTimeoutMs: 15,
        now: clock.now,
        sleep: clock.sleep,
      }),
    /timed out/
  );
});
