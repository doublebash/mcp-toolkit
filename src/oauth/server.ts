import { Hono, type Context, type MiddlewareHandler } from "hono";
import { z } from "zod";
import { sha256Base64Url } from "../crypto/encoding.js";
import { timingSafeEqual } from "../crypto/timing.js";
import { log } from "../log/log.js";
import { approvePage, deniedPage } from "../http/pages.js";
import { escapeHtml } from "../http/escape.js";
import { isAllowedRedirectUri } from "./redirect.js";
import {
  approvalCodeFingerprint,
  checkRefreshToken,
  DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
  rotateRefreshLogin,
  startRefreshLogin,
} from "./refresh.js";
import { issueBearer } from "./tokens.js";

const AUTH_CODE_KEY_PREFIX = "code:";
const DEFAULT_AUTH_CODE_TTL_SECONDS = 5 * 60;
const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
// Shorter when logins can renew themselves.
const DEFAULT_RENEWABLE_ACCESS_TOKEN_TTL_SECONDS = 60 * 60;
// The smallest expirationTtl Workers KV accepts.
const MIN_REFRESH_TOKEN_TTL_SECONDS = 60;
const DEFAULT_OAUTH_STATE_MAX_LENGTH = 512;
const DEFAULT_REGISTER_BODY_MAX_BYTES = 4 * 1024;
const DEFAULT_REGISTER_MAX_REDIRECT_URIS = 5;

const authCodePayloadSchema = z.object({
  codeChallenge: z.string().min(1),
  redirectUri: z.string().url(),
  clientId: z.string().min(1),
  expiresAt: z.number().int().nonnegative(),
  codeFingerprint: z.string().min(1).optional(),
});

type AuthCodePayload = z.infer<typeof authCodePayloadSchema>;

export interface OAuthServerOptions<Env extends object> {
  serverName: string;
  serverDescription?: string;
  logo?: string;
  approvalCodeName: string;
  kv: (env: Env) => KVNamespace;
  approvalCodeSecret: (env: Env) => string;
  allowedRedirectHosts: ReadonlySet<string>;
  allowedRedirectSchemes?: ReadonlySet<string>;
  rateLimiters?: {
    approve?: MiddlewareHandler<{ Bindings: Env }>;
    token?: MiddlewareHandler<{ Bindings: Env }>;
    register?: MiddlewareHandler<{ Bindings: Env }>;
  };
  /** Defaults to 30 days, or one hour when `refreshTokens` is set. */
  accessTokenTtlSeconds?: number;
  /**
   * Opts in to the `refresh_token` grant. `ttlSeconds` is how long an unused login
   * lasts (default 90 days, minimum 60); each renewal restarts it.
   */
  refreshTokens?: { ttlSeconds?: number };
  authCodeTtlSeconds?: number;
  oauthStateMaxLength?: number;
  registerBodyMaxBytes?: number;
  registerMaxRedirectUris?: number;
}

export interface OAuthServerHandle<Env extends object> {
  routes: Hono<{ Bindings: Env }>;
}

export function createOAuthServer<Env extends object>(
  options: OAuthServerOptions<Env>,
): OAuthServerHandle<Env> {
  // Null when renewal is off.
  const refreshTtl = options.refreshTokens
    ? (options.refreshTokens.ttlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS)
    : null;
  if (
    refreshTtl !== null &&
    (!Number.isInteger(refreshTtl) || refreshTtl < MIN_REFRESH_TOKEN_TTL_SECONDS)
  ) {
    throw new Error(
      `refreshTokens.ttlSeconds must be an integer of at least ${MIN_REFRESH_TOKEN_TTL_SECONDS}`,
    );
  }
  const grantTypes =
    refreshTtl === null ? ["authorization_code"] : ["authorization_code", "refresh_token"];
  const accessTokenTtl =
    options.accessTokenTtlSeconds ??
    (refreshTtl === null
      ? DEFAULT_ACCESS_TOKEN_TTL_SECONDS
      : DEFAULT_RENEWABLE_ACCESS_TOKEN_TTL_SECONDS);
  const authCodeTtl = options.authCodeTtlSeconds ?? DEFAULT_AUTH_CODE_TTL_SECONDS;
  const stateMax = options.oauthStateMaxLength ?? DEFAULT_OAUTH_STATE_MAX_LENGTH;
  const registerBodyMax = options.registerBodyMaxBytes ?? DEFAULT_REGISTER_BODY_MAX_BYTES;
  const registerMaxUris = options.registerMaxRedirectUris ?? DEFAULT_REGISTER_MAX_REDIRECT_URIS;

  const redirectOpts = {
    allowedHosts: options.allowedRedirectHosts,
    ...(options.allowedRedirectSchemes !== undefined
      ? { allowedSchemes: options.allowedRedirectSchemes }
      : {}),
  };

  const authorizeQuerySchema = z.object({
    response_type: z.literal("code"),
    client_id: z.string().min(1).max(256),
    redirect_uri: z.string().url(),
    state: z.string().max(stateMax).optional(),
    code_challenge: z.string().min(1).max(128),
    code_challenge_method: z.literal("S256"),
  });

  const approveParamsSchema = z.object({
    redirect_uri: z.string().url(),
    client_id: z.string().min(1).max(256),
    state: z.string().max(stateMax).optional(),
    code_challenge: z.string().min(1).max(128),
  });

  const tokenBodySchema = z.object({
    grant_type: z.literal("authorization_code"),
    code: z.string().min(1).max(256),
    code_verifier: z.string().min(43).max(128),
    redirect_uri: z.string().url(),
    client_id: z.string().min(1).max(256).optional(),
  });

  // Extra fields (scope, resource) are ignored.
  const refreshBodySchema = z.object({
    grant_type: z.literal("refresh_token"),
    refresh_token: z.string().min(1).max(256),
    client_id: z.string().min(1).max(256),
  });

  const registerBodySchema = z
    .object({
      client_name: z.string().min(1).max(256).optional(),
      redirect_uris: z
        .array(z.string().url().max(2048))
        .max(registerMaxUris)
        .optional(),
    })
    .passthrough();

  const app = new Hono<{ Bindings: Env }>();

  type Ctx = Context<{ Bindings: Env }>;

  // ── Well-known metadata ──────────────────────────────────────────────────
  app.get("/.well-known/oauth-protected-resource", (c) => {
    const base = new URL(c.req.url).origin;
    return c.json({
      resource: `${base}/mcp`,
      authorization_servers: [base],
    });
  });

  app.get("/.well-known/oauth-authorization-server", (c) => {
    const base = new URL(c.req.url).origin;
    return c.json({
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      registration_endpoint: `${base}/register`,
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      grant_types_supported: grantTypes,
      token_endpoint_auth_methods_supported: ["none"],
      ...(refreshTtl === null ? {} : { scopes_supported: ["offline_access"] }),
    });
  });

  // ── /authorize ────────────────────────────────────────────────────────────
  app.get("/authorize", (c) => {
    const parsed = authorizeQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.text("invalid_request: malformed query parameters", 400);
    }
    const { redirect_uri, state, code_challenge, client_id } = parsed.data;
    if (!isAllowedRedirectUri(redirect_uri, redirectOpts)) {
      return c.text("invalid_request: redirect_uri not permitted", 400);
    }
    const safeParams = escapeHtml(
      JSON.stringify({ redirect_uri, state, code_challenge, client_id }),
    );
    return c.html(
      approvePage({
        serverName: options.serverName,
        ...(options.serverDescription !== undefined
          ? { serverDescription: options.serverDescription }
          : {}),
        approvalCodeName: options.approvalCodeName,
        safeParams,
        ...(options.logo !== undefined ? { logo: options.logo } : {}),
      }),
    );
  });

  // ── /approve ──────────────────────────────────────────────────────────────
  const approveHandler = async (c: Ctx): Promise<Response> => {
    const form = await c.req.formData();
    const code = form.get("code");
    const paramsRaw = form.get("params");
    if (typeof code !== "string" || typeof paramsRaw !== "string") {
      return c.text("Bad request", 400);
    }
    if (code.length > 512) return c.text("Bad request", 400);

    const expected = options.approvalCodeSecret(c.env) ?? "";
    const ok = await timingSafeEqual(code, expected);
    if (!expected || !ok) {
      log.warn("approve_denied", { server: options.serverName });
      return c.html(deniedPage(options.serverName), 401);
    }

    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(paramsRaw);
    } catch {
      return c.text("Bad request: invalid params", 400);
    }
    const parsed = approveParamsSchema.safeParse(parsedRaw);
    if (!parsed.success) return c.text("Bad request: invalid params", 400);

    const { redirect_uri, state, code_challenge, client_id } = parsed.data;
    if (!isAllowedRedirectUri(redirect_uri, redirectOpts)) {
      return c.text("Bad request: redirect_uri not permitted", 400);
    }

    const authCode = crypto.randomUUID();
    const payload: AuthCodePayload = {
      codeChallenge: code_challenge,
      redirectUri: redirect_uri,
      clientId: client_id,
      expiresAt: Date.now() + authCodeTtl * 1000,
      ...(refreshTtl === null
        ? {}
        : { codeFingerprint: await approvalCodeFingerprint(expected, options.serverName) }),
    };
    await options
      .kv(c.env)
      .put(`${AUTH_CODE_KEY_PREFIX}${authCode}`, JSON.stringify(payload), {
        expirationTtl: authCodeTtl,
      });

    const redirectUrl = new URL(redirect_uri);
    redirectUrl.searchParams.set("code", authCode);
    if (state) redirectUrl.searchParams.set("state", state);

    log.info("approve_granted", { server: options.serverName, clientId: client_id });
    return c.redirect(redirectUrl.toString());
  };

  if (options.rateLimiters?.approve) {
    app.post("/approve", options.rateLimiters.approve, approveHandler);
  } else {
    app.post("/approve", approveHandler);
  }

  // ── /token ────────────────────────────────────────────────────────────────
  const refreshGrant = async (
    c: Ctx,
    body: Record<string, unknown>,
    ttlSeconds: number,
  ): Promise<Response> => {
    const parsed = refreshBodySchema.safeParse(body);
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const { refresh_token, client_id } = parsed.data;

    const refuse = (reason: string): Response => {
      log.warn("refresh_refused", { server: options.serverName, clientId: client_id, reason });
      return c.json({ error: "invalid_grant" }, 400);
    };

    // A missing secret is a server fault, so the login is left in place.
    const approvalCode = options.approvalCodeSecret(c.env) ?? "";
    if (!approvalCode) return refuse("no_approval_code");

    const kv = options.kv(c.env);
    const check = await checkRefreshToken(kv, {
      refreshToken: refresh_token,
      clientId: client_id,
      serverName: options.serverName,
      codeFingerprint: await approvalCodeFingerprint(approvalCode, options.serverName),
    });
    if (!check.ok) return refuse(check.reason);

    // Bearer first: if either write fails, the presented refresh token still works.
    const { redirectUri } = check.login;
    const issued = await issueBearer(kv, {
      clientId: check.login.clientId,
      ...(redirectUri !== undefined ? { redirectUri } : {}),
      ttlSeconds: accessTokenTtl,
    });
    const refreshToken = await rotateRefreshLogin(kv, check, { ttlSeconds });

    log.info("token_refreshed", { server: options.serverName, clientId: client_id });

    return c.json({
      access_token: issued.rawToken,
      token_type: "Bearer",
      expires_in: accessTokenTtl,
      refresh_token: refreshToken,
    });
  };

  const tokenHandler = async (c: Ctx): Promise<Response> => {
    const contentType = c.req.header("Content-Type") ?? "";
    let body: Record<string, unknown>;
    try {
      if (contentType.includes("application/json")) {
        body = (await c.req.json()) as Record<string, unknown>;
      } else {
        const form = await c.req.formData();
        const entries: [string, unknown][] = [];
        form.forEach((v, k) => entries.push([k, v]));
        body = Object.fromEntries(entries);
      }
    } catch {
      return c.json({ error: "invalid_request" }, 400);
    }

    // A JSON body can be `null`, hence the optional access.
    if (refreshTtl !== null && body?.grant_type === "refresh_token") {
      return refreshGrant(c, body, refreshTtl);
    }

    const parsed = tokenBodySchema.safeParse(body);
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const { code, code_verifier, redirect_uri, client_id } = parsed.data;

    const kv = options.kv(c.env);
    const stored = await kv.get(`${AUTH_CODE_KEY_PREFIX}${code}`);
    if (!stored) return c.json({ error: "invalid_grant" }, 400);

    let payloadRaw: unknown;
    try {
      payloadRaw = JSON.parse(stored);
    } catch {
      await kv.delete(`${AUTH_CODE_KEY_PREFIX}${code}`);
      return c.json({ error: "server_error" }, 500);
    }
    const payloadResult = authCodePayloadSchema.safeParse(payloadRaw);
    if (!payloadResult.success) {
      await kv.delete(`${AUTH_CODE_KEY_PREFIX}${code}`);
      return c.json({ error: "server_error" }, 500);
    }
    const payload = payloadResult.data;

    if (Date.now() > payload.expiresAt) {
      await kv.delete(`${AUTH_CODE_KEY_PREFIX}${code}`);
      return c.json({ error: "invalid_grant" }, 400);
    }
    if (redirect_uri !== payload.redirectUri) return c.json({ error: "invalid_grant" }, 400);
    if (client_id && client_id !== payload.clientId) return c.json({ error: "invalid_grant" }, 400);

    const verifierHash = await sha256Base64Url(code_verifier);
    if (!(await timingSafeEqual(verifierHash, payload.codeChallenge))) {
      return c.json({ error: "invalid_grant" }, 400);
    }

    await kv.delete(`${AUTH_CODE_KEY_PREFIX}${code}`);

    let renewable: { codeFingerprint: string; ttlSeconds: number } | undefined;
    if (refreshTtl !== null) {
      // A code approved before renewal was switched on cannot start a renewable login.
      const { codeFingerprint } = payload;
      if (codeFingerprint === undefined) return c.json({ error: "invalid_grant" }, 400);
      renewable = { codeFingerprint, ttlSeconds: refreshTtl };
    }

    const issued = await issueBearer(kv, {
      clientId: payload.clientId,
      redirectUri: payload.redirectUri,
      ttlSeconds: accessTokenTtl,
    });

    const refreshToken = renewable
      ? await startRefreshLogin(kv, {
          serverName: options.serverName,
          clientId: payload.clientId,
          redirectUri: payload.redirectUri,
          ...renewable,
        })
      : undefined;

    log.info("token_issued", {
      server: options.serverName,
      clientId: payload.clientId,
      expiresAt: issued.expiresAt,
    });

    return c.json({
      access_token: issued.rawToken,
      token_type: "Bearer",
      expires_in: accessTokenTtl,
      ...(refreshToken !== undefined ? { refresh_token: refreshToken } : {}),
    });
  };

  if (options.rateLimiters?.token) {
    app.post("/token", options.rateLimiters.token, tokenHandler);
  } else {
    app.post("/token", tokenHandler);
  }

  // ── /register ─────────────────────────────────────────────────────────────
  const registerHandler = async (c: Ctx): Promise<Response> => {
    const lenHeader = c.req.header("Content-Length");
    if (lenHeader && Number(lenHeader) > registerBodyMax) {
      return c.json({ error: "invalid_request" }, 413);
    }
    let raw: unknown = {};
    try {
      const text = await c.req.text();
      if (text.length > registerBodyMax) {
        return c.json({ error: "invalid_request" }, 413);
      }
      if (text.trim().length > 0) raw = JSON.parse(text);
    } catch {
      // empty/invalid body — proceed with empty metadata
    }
    const parsed = registerBodySchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: "invalid_client_metadata" }, 400);

    return c.json(
      {
        client_id: crypto.randomUUID(),
        client_id_issued_at: Math.floor(Date.now() / 1000),
        ...(parsed.data.redirect_uris ? { redirect_uris: parsed.data.redirect_uris } : {}),
        ...(parsed.data.client_name ? { client_name: parsed.data.client_name } : {}),
        token_endpoint_auth_method: "none",
        grant_types: grantTypes,
        response_types: ["code"],
        code_challenge_methods: ["S256"],
      },
      201,
    );
  };

  if (options.rateLimiters?.register) {
    app.post("/register", options.rateLimiters.register, registerHandler);
  } else {
    app.post("/register", registerHandler);
  }

  return { routes: app };
}

export const OAUTH_PUBLIC_PATHS: ReadonlySet<string> = new Set([
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
  "/authorize",
  "/approve",
  "/token",
  "/register",
]);
