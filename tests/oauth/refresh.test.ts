import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import {
  approvalCodeFingerprint,
  checkRefreshToken,
  DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
  rotateRefreshLogin,
  startRefreshLogin,
} from "../../src/oauth/refresh.js";

interface TestEnv {
  TEST_KV: KVNamespace;
}
const kv = (env as unknown as TestEnv).TEST_KV;

async function clearKv() {
  const list = await kv.list();
  await Promise.all(list.keys.map((k) => kv.delete(k.name)));
}

const base = { serverName: "S", clientId: "c", codeFingerprint: "f", ttlSeconds: 1000 };

function check(
  token: string,
  over: { clientId?: string; serverName?: string; codeFingerprint?: string; now?: number } = {},
) {
  return checkRefreshToken(kv, {
    refreshToken: token,
    clientId: "c",
    serverName: "S",
    codeFingerprint: "f",
    ...over,
  });
}

async function renew(token: string): Promise<string> {
  const c = await check(token);
  if (!c.ok) throw new Error(c.reason);
  return rotateRefreshLogin(kv, c, { ttlSeconds: 1000 });
}

// Wraps the namespace to record writes, and optionally to fail one of them.
function recordingKv(failPut: (key: string) => boolean = () => false) {
  const ops: { op: "put" | "delete"; key: string; ttl?: number | undefined }[] = [];
  const wrapped = {
    get: (key: string) => kv.get(key),
    async put(key: string, value: string, options?: { expirationTtl?: number }) {
      if (failPut(key)) throw new Error("put failed");
      ops.push({ op: "put", key, ttl: options?.expirationTtl });
      await kv.put(key, value, options);
    },
    async delete(key: string) {
      ops.push({ op: "delete", key });
      await kv.delete(key);
    },
  } as unknown as KVNamespace;
  return { kv: wrapped, ops };
}

describe("refresh logins", () => {
  beforeEach(clearKv);

  it("rotates and keeps the previous token until the new one is used", async () => {
    const t1 = await startRefreshLogin(kv, base);
    const t2 = await renew(t1);
    expect(t2).not.toBe(t1);
    expect((await check(t1)).ok).toBe(true);
    await renew(t2);
    expect((await check(t1)).ok).toBe(false);
  });

  it("replaces the unused token when the previous one is presented again", async () => {
    const t1 = await startRefreshLogin(kv, base);
    const lost = await renew(t1);
    const t3 = await renew(t1);
    expect((await check(lost)).ok).toBe(false);
    expect((await check(t3)).ok).toBe(true);
  });

  it.each([
    [{ clientId: "other" }, "client_mismatch"],
    [{ serverName: "other" }, "server_mismatch"],
  ])("refuses %o", async (over, reason) => {
    const t = await startRefreshLogin(kv, base);
    expect(await check(t, over)).toEqual({ ok: false, reason });
  });

  it("refuses an unknown token", async () => {
    expect(await check("nope")).toEqual({ ok: false, reason: "unknown" });
  });

  it("refuses an expired login", async () => {
    const t = await startRefreshLogin(kv, { ...base, now: 0 });
    expect(await check(t, { now: 1_000_001 })).toEqual({ ok: false, reason: "expired" });
  });

  it("removes the login when the approval code changed", async () => {
    const t = await startRefreshLogin(kv, base);
    expect(await check(t, { codeFingerprint: "g" })).toEqual({ ok: false, reason: "code_changed" });
    expect((await kv.list({ prefix: "refresh_login:" })).keys).toHaveLength(0);
  });

  it("refuses a retired token whose key is still readable", async () => {
    const t1 = await startRefreshLogin(kv, base);
    const staleKey = (await kv.list({ prefix: "refresh:" })).keys[0]!.name;
    const id = (await kv.get(staleKey))!;
    await renew(await renew(t1));
    await kv.put(staleKey, id);
    expect(await check(t1)).toEqual({ ok: false, reason: "retired" });
  });

  it("restarts the lifetime on each renewal", async () => {
    const t = await startRefreshLogin(kv, { ...base, now: 0 });
    const c = await check(t, { now: 900_000 });
    if (!c.ok) throw new Error(c.reason);
    const t2 = await rotateRefreshLogin(kv, c, { ttlSeconds: 1000, now: 900_000 });
    expect((await check(t2, { now: 1_500_000 })).ok).toBe(true);
  });

  it("stores no raw token", async () => {
    const t = await startRefreshLogin(kv, base);
    for (const { name } of (await kv.list()).keys) expect(name + (await kv.get(name))).not.toContain(t);
  });

  it("defaults to a 90 day lifetime", () => {
    expect(DEFAULT_REFRESH_TOKEN_TTL_SECONDS).toBe(90 * 24 * 60 * 60);
  });

  it("treats a record that fails to parse as unknown", async () => {
    const t = await startRefreshLogin(kv, base);
    const recordKey = (await kv.list({ prefix: "refresh_login:" })).keys[0]!.name;
    for (const stored of ["not json", JSON.stringify({ clientId: "c" })]) {
      await kv.put(recordKey, stored);
      expect(await check(t)).toEqual({ ok: false, reason: "unknown" });
    }
  });

  it("writes new, previous, record, then deletes the retired key, restarting each expiry", async () => {
    const t1 = await startRefreshLogin(kv, base);
    const t2 = await renew(t1);
    const first = await check(t1);
    const c = await check(t2);
    if (!first.ok || !c.ok) throw new Error("expected both tokens to be live");
    const recorder = recordingKv();
    await rotateRefreshLogin(recorder.kv, c, { ttlSeconds: 2000 });
    const stored = (await kv.get(`refresh_login:${c.loginId}`))!;
    const { currentHash } = JSON.parse(stored) as { currentHash: string };
    expect(recorder.ops).toEqual([
      { op: "put", key: `refresh:${currentHash}`, ttl: 2000 },
      { op: "put", key: `refresh:${c.presentedHash}`, ttl: 2000 },
      { op: "put", key: `refresh_login:${c.loginId}`, ttl: 2000 },
      { op: "delete", key: `refresh:${first.presentedHash}` },
    ]);
  });

  it("leaves the old token usable when saving the record fails", async () => {
    const t1 = await startRefreshLogin(kv, base);
    const c = await check(t1);
    if (!c.ok) throw new Error(c.reason);
    const failing = recordingKv((key) => key.startsWith("refresh_login:"));
    await expect(rotateRefreshLogin(failing.kv, c, { ttlSeconds: 1000 })).rejects.toThrow(
      "put failed",
    );
    expect((await check(t1)).ok).toBe(true);
  });
});

describe("approvalCodeFingerprint", () => {
  it("is the base64url HMAC-SHA-256 of a server-scoped label, keyed by the code", async () => {
    // printf 'mcp-toolkit:refresh:S' | openssl dgst -sha256 -hmac 'approval-code' -binary
    expect(await approvalCodeFingerprint("approval-code", "S")).toBe(
      "1hQnqlzrv7Y6VMlZu_hYRO1Um1rx5ljaQthgdZ3-FGA",
    );
  });
});
