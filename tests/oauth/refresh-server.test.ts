import { env } from "cloudflare:test";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sha256Base64Url } from "../../src/crypto/encoding.js";
import { createBearerMiddleware } from "../../src/oauth/middleware.js";
import {
  createOAuthServer,
  OAUTH_PUBLIC_PATHS,
  type OAuthServerOptions,
} from "../../src/oauth/server.js";
import { lookupBearer } from "../../src/oauth/tokens.js";

interface TestEnv {
  TEST_KV: KVNamespace;
}
const testEnv = env as unknown as TestEnv;

const APPROVAL_CODE = "the-approval-code";
const VERIFIER = "x".repeat(64);

async function clearKv() {
  const list = await testEnv.TEST_KV.list();
  await Promise.all(list.keys.map((k) => testEnv.TEST_KV.delete(k.name)));
}

const serverOptions: OAuthServerOptions<TestEnv> = {
  serverName: "Test MCP",
  approvalCodeName: "TEST_APPROVAL",
  kv: (e) => e.TEST_KV,
  approvalCodeSecret: () => APPROVAL_CODE,
  allowedRedirectHosts: new Set(["claude.ai"]),
};

function makeApp(
  opts: { code?: () => string; accessTokenTtlSeconds?: number; refresh?: boolean } = {},
) {
  const { routes } = createOAuthServer<TestEnv>({
    ...serverOptions,
    approvalCodeSecret: opts.code ?? (() => APPROVAL_CODE),
    ...(opts.accessTokenTtlSeconds !== undefined
      ? { accessTokenTtlSeconds: opts.accessTokenTtlSeconds }
      : {}),
    ...((opts.refresh ?? true) ? { refreshTokens: {} } : {}),
  });
  const app = new Hono<{ Bindings: TestEnv }>();
  app.use(
    "*",
    createBearerMiddleware({
      kv: (e) => (e as TestEnv).TEST_KV,
      publicPaths: OAUTH_PUBLIC_PATHS,
      realm: "Test MCP",
    }),
  );
  app.route("/", routes);
  app.get("/private", (c) => c.json({ ok: true, clientId: c.get("clientId") }));
  return app;
}

type App = Hono<{ Bindings: TestEnv }>;

interface TokenBody {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
}

async function approve(app: App): Promise<string> {
  const res = await app.fetch(
    new Request("https://x.test/approve", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code: APPROVAL_CODE,
        params: JSON.stringify({
          redirect_uri: "https://claude.ai/cb",
          client_id: "client-a",
          code_challenge: await sha256Base64Url(VERIFIER),
        }),
      }),
      redirect: "manual",
    }),
    testEnv,
  );
  expect(res.status).toBe(302);
  return new URL(res.headers.get("Location")!).searchParams.get("code")!;
}

async function exchange(app: App, authCode: string): Promise<Response> {
  return app.fetch(
    new Request("https://x.test/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: authCode,
        code_verifier: VERIFIER,
        redirect_uri: "https://claude.ai/cb",
      }),
    }),
    testEnv,
  );
}

async function signIn(app: App): Promise<TokenBody> {
  const res = await exchange(app, await approve(app));
  expect(res.status).toBe(200);
  return (await res.json()) as TokenBody;
}

async function refresh(
  app: App,
  fields: Record<string, string>,
  asJson = false,
  bindings: TestEnv = testEnv,
): Promise<Response> {
  return app.fetch(
    new Request("https://x.test/token", {
      method: "POST",
      headers: {
        "Content-Type": asJson ? "application/json" : "application/x-www-form-urlencoded",
      },
      body: asJson ? JSON.stringify(fields) : new URLSearchParams(fields),
    }),
    bindings,
  );
}

function renewal(refreshToken: string) {
  return { grant_type: "refresh_token", refresh_token: refreshToken, client_id: "client-a" };
}

async function privateStatus(app: App, accessToken: string): Promise<number> {
  const res = await app.fetch(
    new Request("https://x.test/private", {
      headers: { Authorization: `Bearer ${accessToken}` },
    }),
    testEnv,
  );
  return res.status;
}

async function metadata(app: App): Promise<Response> {
  return app.fetch(
    new Request("https://x.test/.well-known/oauth-authorization-server"),
    testEnv,
  );
}

async function register(app: App): Promise<Response> {
  return app.fetch(new Request("https://x.test/register", { method: "POST" }), testEnv);
}

async function loginRecords() {
  const { keys } = await testEnv.TEST_KV.list({ prefix: "refresh_login:" });
  return Promise.all(
    keys.map(
      async (k) =>
        JSON.parse((await testEnv.TEST_KV.get(k.name))!) as {
          lastRenewedAt: number;
          expiresAt: number;
        },
    ),
  );
}

describe("createOAuthServer with refresh tokens", () => {
  beforeEach(clearKv);
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("advertises renewal", async () => {
    const app = makeApp();
    const meta = (await (await metadata(app)).json()) as Record<string, unknown>;
    const registration = (await (await register(app)).json()) as Record<string, unknown>;
    expect(meta.grant_types_supported).toEqual(["authorization_code", "refresh_token"]);
    expect(meta.scopes_supported).toEqual(["offline_access"]);
    expect(registration.grant_types).toEqual(["authorization_code", "refresh_token"]);
  });

  it("returns a one-hour access token and a refresh token", async () => {
    const body = await signIn(makeApp());
    expect(body.expires_in).toBe(3600);
    expect(typeof body.refresh_token).toBe("string");
  });

  it("renews", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const res = await refresh(app, renewal(first.refresh_token));
    expect(res.status).toBe(200);
    const next = (await res.json()) as TokenBody;
    expect(next.token_type).toBe("Bearer");
    expect(next.access_token).not.toBe(first.access_token);
    expect(next.refresh_token).not.toBe(first.refresh_token);
    expect(next.expires_in).toBe(3600);
    expect(await privateStatus(app, first.access_token)).toBe(200);
    expect(await privateStatus(app, next.access_token)).toBe(200);
    const rec = await lookupBearer(testEnv.TEST_KV, next.access_token);
    expect(rec?.clientId).toBe("client-a");
    expect(rec?.redirectUri).toBe("https://claude.ai/cb");
  });

  it("renews again with the new refresh token", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const second = (await (await refresh(app, renewal(first.refresh_token))).json()) as TokenBody;
    expect((await refresh(app, renewal(second.refresh_token))).status).toBe(200);
  });

  it("gives a login 90 days from each renewal", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const ninetyDaysMs = 90 * 24 * 60 * 60 * 1000;
    const [started] = await loginRecords();
    expect(started!.expiresAt - started!.lastRenewedAt).toBe(ninetyDaysMs);
    expect((await refresh(app, renewal(first.refresh_token))).status).toBe(200);
    const [renewed] = await loginRecords();
    expect(renewed!.expiresAt - renewed!.lastRenewedAt).toBe(ninetyDaysMs);
  });

  it("writes the new access token before rotating the login", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const puts: string[] = [];
    const kv = testEnv.TEST_KV;
    const recording = {
      get: (key: string) => kv.get(key),
      async put(key: string, value: string, options?: { expirationTtl?: number }) {
        puts.push(key.slice(0, key.indexOf(":") + 1));
        await kv.put(key, value, options);
      },
      delete: (key: string) => kv.delete(key),
    } as unknown as KVNamespace;
    const res = await refresh(app, renewal(first.refresh_token), false, { TEST_KV: recording });
    expect(res.status).toBe(200);
    expect(puts).toEqual(["bearer:", "refresh:", "refresh:", "refresh_login:"]);
  });

  it("honours an explicit access lifetime", async () => {
    const app = makeApp({ accessTokenTtlSeconds: 120 });
    const body = await signIn(app);
    expect(body.expires_in).toBe(120);
    const next = (await (await refresh(app, renewal(body.refresh_token))).json()) as TokenBody;
    expect(next.expires_in).toBe(120);
    const rec = await lookupBearer(testEnv.TEST_KV, next.access_token);
    expect(rec!.expiresAt - rec!.issuedAt).toBe(120_000);
  });

  it("honours an explicit refresh lifetime of at least 60 seconds", async () => {
    const { routes } = createOAuthServer<TestEnv>({
      ...serverOptions,
      refreshTokens: { ttlSeconds: 60 },
    });
    await signIn(routes);
    const [login] = await loginRecords();
    expect(login!.expiresAt - login!.lastRenewedAt).toBe(60_000);
  });

  it.each([59, 0, -60, 90.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects a refresh lifetime of %s",
    (ttlSeconds) => {
      expect(() =>
        createOAuthServer<TestEnv>({ ...serverOptions, refreshTokens: { ttlSeconds } }),
      ).toThrow("refreshTokens.ttlSeconds must be an integer of at least 60");
    },
  );

  it("refuses after the approval code changes", async () => {
    let code = APPROVAL_CODE;
    const app = makeApp({ code: () => code });
    const first = await signIn(app);
    code = "a-new-approval-code";
    const res = await refresh(app, renewal(first.refresh_token));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_grant" });
    expect(await loginRecords()).toHaveLength(0);
  });

  it.each([{ client_id: "other" }, { refresh_token: "nope" }])(
    "answers invalid_grant for %o",
    async (over) => {
      const app = makeApp();
      const first = await signIn(app);
      const res = await refresh(app, { ...renewal(first.refresh_token), ...over });
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid_grant" });
    },
  );

  it("ignores extra fields", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const res = await refresh(app, {
      ...renewal(first.refresh_token),
      scope: "offline_access",
      resource: "https://x.test/mcp",
    });
    expect(res.status).toBe(200);
  });

  it("accepts a JSON body", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const res = await refresh(app, renewal(first.refresh_token), true);
    expect(res.status).toBe(200);
  });

  it.each(["", undefined])("keeps the login when the approval code is %o", async (missing) => {
    let code = APPROVAL_CODE;
    const app = makeApp({ code: () => code });
    const first = await signIn(app);
    code = missing as string;
    const res = await refresh(app, renewal(first.refresh_token));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_grant" });
    expect((await testEnv.TEST_KV.list({ prefix: "refresh_login:" })).keys).toHaveLength(1);
    code = APPROVAL_CODE;
    expect((await refresh(app, renewal(first.refresh_token))).status).toBe(200);
  });

  it("refuses a sign-in code with no fingerprint", async () => {
    await testEnv.TEST_KV.put(
      "code:old",
      JSON.stringify({
        codeChallenge: await sha256Base64Url(VERIFIER),
        redirectUri: "https://claude.ai/cb",
        clientId: "client-a",
        expiresAt: Date.now() + 300_000,
      }),
      { expirationTtl: 300 },
    );
    const res = await exchange(makeApp(), "old");
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_grant" });
    expect((await testEnv.TEST_KV.list()).keys).toHaveLength(0);
  });

  it("requires client_id", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const res = await refresh(app, {
      grant_type: "refresh_token",
      refresh_token: first.refresh_token,
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
  });

  it.each([{ refresh_token: "" }, { refresh_token: "r".repeat(257) }, { client_id: "c".repeat(257) }])(
    "answers invalid_request for out-of-range fields %#",
    async (over) => {
      const res = await refresh(makeApp(), { ...renewal("t"), ...over });
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "invalid_request" });
    },
  );

  it("answers invalid_request for a JSON null body", async () => {
    const res = await makeApp().fetch(
      new Request("https://x.test/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "null",
      }),
      testEnv,
    );
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
  });

  it("never logs the token or the approval code", async () => {
    const lines: unknown[] = [];
    for (const method of ["log", "warn", "error"] as const) {
      vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
        lines.push(...args);
      });
    }
    let code = APPROVAL_CODE;
    const app = makeApp({ code: () => code });
    const first = await signIn(app);
    const next = (await (await refresh(app, renewal(first.refresh_token))).json()) as TokenBody;
    code = "a-new-approval-code";
    expect((await refresh(app, renewal(next.refresh_token))).status).toBe(400);

    const output = lines.join("\n");
    expect(output).toContain('"msg":"token_refreshed","server":"Test MCP","clientId":"client-a"');
    expect(output).toContain(
      '"msg":"refresh_refused","server":"Test MCP","clientId":"client-a","reason":"code_changed"',
    );
    for (const secret of [
      APPROVAL_CODE,
      "a-new-approval-code",
      first.access_token,
      first.refresh_token,
      next.access_token,
      next.refresh_token,
    ]) {
      expect(output).not.toContain(secret);
    }
  });

  it("stores no raw token or approval code", async () => {
    const app = makeApp();
    const first = await signIn(app);
    const res = await refresh(app, renewal(first.refresh_token));
    expect(res.status).toBe(200);
    const next = (await res.json()) as TokenBody;
    await approve(app); // leaves an unredeemed sign-in code in KV
    for (const { name } of (await testEnv.TEST_KV.list()).keys) {
      const entry = name + (await testEnv.TEST_KV.get(name));
      for (const secret of [
        APPROVAL_CODE,
        first.access_token,
        first.refresh_token,
        next.access_token,
        next.refresh_token,
      ]) {
        expect(entry).not.toContain(secret);
      }
    }
  });

  it("stays off by default", async () => {
    const app = makeApp({ refresh: false });
    const body = await signIn(app);
    expect(body.expires_in).toBe(2592000);
    expect(Object.keys(body)).toEqual(["access_token", "token_type", "expires_in"]);
    const res = await refresh(app, renewal("anything"));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
    expect((await testEnv.TEST_KV.list({ prefix: "refresh" })).keys).toHaveLength(0);
  });

  it("leaves metadata, registration and stored sign-in codes unchanged when off", async () => {
    const app = makeApp({ refresh: false });
    expect(await (await metadata(app)).text()).toBe(
      JSON.stringify({
        issuer: "https://x.test",
        authorization_endpoint: "https://x.test/authorize",
        token_endpoint: "https://x.test/token",
        registration_endpoint: "https://x.test/register",
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
        grant_types_supported: ["authorization_code"],
        token_endpoint_auth_methods_supported: ["none"],
      }),
    );
    const registration = (await (await register(app)).json()) as Record<string, unknown>;
    expect(registration.grant_types).toEqual(["authorization_code"]);
    const authCode = await approve(app);
    const stored = JSON.parse((await testEnv.TEST_KV.get(`code:${authCode}`))!) as object;
    expect(Object.keys(stored)).toEqual(["codeChallenge", "redirectUri", "clientId", "expiresAt"]);
  });
});
