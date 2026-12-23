import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createProxiedOAuthStore,
  type TokenData,
} from "../../src/upstreamAuth/proxiedOAuth.js";
import { ToolError } from "../../src/errors/ToolError.js";

interface TestEnv {
  TEST_KV: KVNamespace;
}
const testEnv = env as unknown as TestEnv;

async function clearKv() {
  const list = await testEnv.TEST_KV.list();
  await Promise.all(list.keys.map((k) => testEnv.TEST_KV.delete(k.name)));
}

function makeStore(overrides?: Partial<Parameters<typeof createProxiedOAuthStore>[0]>) {
  return createProxiedOAuthStore({
    kv: testEnv.TEST_KV,
    tokensKey: "test_tokens",
    encryptionSecret: "test-secret-32-bytes-or-more-ok-here",
    encryptionNamespace: "test-ns-v1",
    refreshEndpoint: "https://refresh.example/token",
    refreshBody: (rt) => ({ grant_type: "refresh_token", refresh_token: rt }),
    refreshLockBackoffMs: 10,
    refreshLockMaxAttempts: 5,
    ...overrides,
  });
}

const NOW = Date.now();
const fresh: TokenData = {
  access_token: "at-1",
  refresh_token: "rt-1",
  expires_at: NOW + 3600_000,
};
const expired: TokenData = {
  access_token: "at-old",
  refresh_token: "rt-old",
  expires_at: NOW - 60_000,
};

describe("proxiedOAuthStore", () => {
  beforeEach(async () => {
    await clearKv();
    vi.restoreAllMocks();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("encrypts tokens at rest and decrypts on read", async () => {
    const store = makeStore();
    await store.saveTokens(fresh);
    const raw = await testEnv.TEST_KV.get("test_tokens");
    expect(raw).not.toBeNull();
    expect(raw).not.toContain("at-1"); // ciphertext shouldn't contain the plaintext access token
    const loaded = await store.getTokens();
    expect(loaded?.access_token).toBe("at-1");
  });

  it.each(["secret-b", ""])(
    "returns null but keeps the stored tokens when the secret is wrong (%j)",
    async (wrongSecret) => {
      const good = makeStore({ encryptionSecret: "secret-a" });
      await good.saveTokens(fresh);
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      expect(await makeStore({ encryptionSecret: wrongSecret }).getTokens()).toBeNull();
      expect(warn).toHaveBeenCalledWith(expect.stringContaining("stored_tokens_unreadable"));
      // Restoring the right secret must bring the connection back.
      expect((await good.getTokens())?.refresh_token).toBe("rt-1");
    },
  );

  it("returns the cached access_token when it isn't near expiry", async () => {
    const store = makeStore();
    await store.saveTokens(fresh);
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const token = await store.getValidAccessToken();
    expect(token).toBe("at-1");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refreshes when the token is near expiry", async () => {
    const store = makeStore();
    await store.saveTokens(expired);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({ access_token: "at-2", refresh_token: "rt-2", expires_in: 1800 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const token = await store.getValidAccessToken();
    expect(token).toBe("at-2");
    const after = await store.getTokens();
    expect(after?.refresh_token).toBe("rt-2");
  });

  it("falls back to existing refresh_token if upstream omits it", async () => {
    const store = makeStore();
    await store.saveTokens(expired);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ access_token: "at-2", expires_in: 1800 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await store.getValidAccessToken();
    const after = await store.getTokens();
    expect(after?.refresh_token).toBe("rt-old"); // kept the existing one
  });

  it("clearTokens calls revokeUpstream if provided and deletes KV", async () => {
    const revoke = vi.fn().mockResolvedValue(undefined);
    const store = makeStore({ revokeUpstream: revoke });
    await store.saveTokens(fresh);
    await store.clearTokens();
    expect(revoke).toHaveBeenCalledWith("rt-1");
    expect(await testEnv.TEST_KV.get("test_tokens")).toBeNull();
  });

  it("throws if no tokens are present", async () => {
    const store = makeStore();
    await expect(store.getValidAccessToken()).rejects.toThrow();
  });

  it("throws a ToolError naming the upstream when there are no tokens", async () => {
    const store = makeStore({ upstreamName: "Xero" });
    const err = await store.getValidAccessToken().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as ToolError).userMessage).toContain("Xero");
    expect((err as ToolError).internalMessage).toBe("upstream not authenticated");
  });

  it("throws a ToolError with the upstream status when refresh is refused", async () => {
    const store = makeStore({ upstreamName: "Xero" });
    await store.saveTokens(expired);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 400 }));
    const err = await store.getValidAccessToken().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as ToolError).userMessage).toContain("400");
    expect((err as ToolError).internalMessage).toBe("token refresh failed: 400");
    expect((err as ToolError).upstreamName).toBe("Xero");
  });

  it("gives the refresh request a timeout and reports an unreachable upstream", async () => {
    const store = makeStore({ upstreamName: "Xero" });
    await store.saveTokens(expired);
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValue(new DOMException("timed out", "TimeoutError"));
    const err = await store.getValidAccessToken().catch((e: unknown) => e);
    expect(fetchSpy.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as ToolError).status).toBe(504);
  });

  it("acquires its own lock when the read-back after writing it was stale", async () => {
    // KV is eventually consistent: the read right after a put can miss it. The caller
    // must still recognise the lock it wrote, instead of waiting on itself until the TTL.
    let staleReadsLeft = 1;
    const kv = wrapKv(testEnv.TEST_KV, async (key, real) => {
      if (key === LOCK && lockWritten && staleReadsLeft > 0) {
        staleReadsLeft -= 1;
        return null;
      }
      return real(key);
    });
    const store = makeStore({ kv });
    await store.saveTokens(expired);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(refreshOk());
    await expect(store.getValidAccessToken()).resolves.toBe("at-2");
  });

  it("by default throws a ToolError when the lock stays held by someone else", async () => {
    const kv = wrapKv(testEnv.TEST_KV, async (key, real) =>
      key === LOCK ? "someone-else" : real(key),
    );
    const store = makeStore({ kv, upstreamName: "Xero" });
    await store.saveTokens(expired);
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const err = await store.getValidAccessToken().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as ToolError).internalMessage).toBe("token refresh: could not acquire lock");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refreshes without the lock on timeout when onLockTimeout is 'refresh'", async () => {
    const kv = wrapKv(testEnv.TEST_KV, async (key, real) =>
      key === LOCK ? "someone-else" : real(key),
    );
    const store = makeStore({ kv, onLockTimeout: "refresh" });
    await store.saveTokens(expired);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(refreshOk());
    await expect(store.getValidAccessToken()).resolves.toBe("at-2");
    expect((await store.getTokens())?.refresh_token).toBe("rt-2");
  });
});

const LOCK = "test_tokens:refresh-lock";
let lockWritten = false;

function refreshOk(): Response {
  return new Response(
    JSON.stringify({ access_token: "at-2", refresh_token: "rt-2", expires_in: 1800 }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );
}

/** KV wrapper whose reads go through `get`; writes and deletes reach the real namespace. */
function wrapKv(
  real: KVNamespace,
  get: (key: string, real: (key: string) => Promise<string | null>) => Promise<string | null>,
): KVNamespace {
  lockWritten = false;
  return {
    get: (key: string) => get(key, (k) => real.get(k)),
    put: async (key: string, value: string, opts?: KVNamespacePutOptions) => {
      if (key === LOCK) lockWritten = true;
      await real.put(key, value, opts);
    },
    delete: (key: string) => real.delete(key),
    list: (opts?: KVNamespaceListOptions) => real.list(opts),
  } as unknown as KVNamespace;
}
