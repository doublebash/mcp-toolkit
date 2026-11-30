import { z } from "zod";
import { bytesToBase64Url, randomBase64UrlToken, sha256Base64Url } from "../crypto/encoding.js";

const REFRESH_KEY_PREFIX = "refresh:";
const LOGIN_KEY_PREFIX = "refresh_login:";

export const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 90 * 24 * 60 * 60;

export interface RefreshLogin {
  serverName: string;
  clientId: string;
  redirectUri?: string;
  codeFingerprint: string;
  currentHash: string;
  previousHash?: string;
  createdAt: number; // Unix ms
  lastRenewedAt: number; // Unix ms
  expiresAt: number; // Unix ms
}

const refreshLoginSchema = z.object({
  serverName: z.string().min(1),
  clientId: z.string().min(1),
  redirectUri: z.string().url().optional(),
  codeFingerprint: z.string().min(1),
  currentHash: z.string().min(1),
  previousHash: z.string().min(1).optional(),
  createdAt: z.number().int().nonnegative(),
  lastRenewedAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().nonnegative(),
});

export type RefreshRefusal =
  | "unknown"
  | "expired"
  | "client_mismatch"
  | "server_mismatch"
  | "retired"
  | "code_changed";

export type RefreshCheck =
  | { ok: true; loginId: string; presentedHash: string; login: RefreshLogin }
  | { ok: false; reason: RefreshRefusal };

export interface StartRefreshLoginInput {
  serverName: string;
  clientId: string;
  redirectUri?: string;
  codeFingerprint: string;
  ttlSeconds: number;
  now?: number;
}

export interface CheckRefreshTokenInput {
  refreshToken: string;
  clientId: string;
  serverName: string;
  codeFingerprint: string;
  now?: number;
}

export interface RotateRefreshLoginInput {
  ttlSeconds: number;
  now?: number;
}

/**
 * Identifies the approval code a login was granted under, without storing the code.
 * HMAC-SHA-256 keyed with the code, over a label scoped to the server name.
 */
export async function approvalCodeFingerprint(
  approvalCode: string,
  serverName: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(approvalCode),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`mcp-toolkit:refresh:${serverName}`),
  );
  return bytesToBase64Url(new Uint8Array(signature));
}

/** Creates a login and returns its first raw refresh token. Only the hash is stored. */
export async function startRefreshLogin(
  kv: KVNamespace,
  input: StartRefreshLoginInput,
): Promise<string> {
  const now = input.now ?? Date.now();
  const loginId = crypto.randomUUID();
  const rawToken = randomBase64UrlToken(32);
  const hash = await sha256Base64Url(rawToken);

  const login: RefreshLogin = {
    serverName: input.serverName,
    clientId: input.clientId,
    ...(input.redirectUri !== undefined ? { redirectUri: input.redirectUri } : {}),
    codeFingerprint: input.codeFingerprint,
    currentHash: hash,
    createdAt: now,
    lastRenewedAt: now,
    expiresAt: now + input.ttlSeconds * 1000,
  };

  const options = { expirationTtl: input.ttlSeconds };
  await kv.put(`${REFRESH_KEY_PREFIX}${hash}`, loginId, options);
  await kv.put(`${LOGIN_KEY_PREFIX}${loginId}`, JSON.stringify(login), options);

  return rawToken;
}

function parseLogin(stored: string): RefreshLogin | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stored);
  } catch {
    return null;
  }
  const result = refreshLoginSchema.safeParse(parsed);
  if (!result.success) return null;
  const { redirectUri, previousHash, ...required } = result.data;
  return {
    ...required,
    ...(redirectUri !== undefined ? { redirectUri } : {}),
    ...(previousHash !== undefined ? { previousHash } : {}),
  };
}

/**
 * Decides whether a refresh token may renew its login. The only write is deleting
 * the login record when the approval code has changed.
 */
export async function checkRefreshToken(
  kv: KVNamespace,
  input: CheckRefreshTokenInput,
): Promise<RefreshCheck> {
  const now = input.now ?? Date.now();
  if (!input.refreshToken) return { ok: false, reason: "unknown" };
  const presentedHash = await sha256Base64Url(input.refreshToken);
  const loginId = await kv.get(`${REFRESH_KEY_PREFIX}${presentedHash}`);
  if (!loginId) return { ok: false, reason: "unknown" };
  const stored = await kv.get(`${LOGIN_KEY_PREFIX}${loginId}`);
  if (!stored) return { ok: false, reason: "unknown" };
  const login = parseLogin(stored);
  if (!login) return { ok: false, reason: "unknown" };

  if (login.expiresAt <= now) return { ok: false, reason: "expired" };
  if (login.clientId !== input.clientId) return { ok: false, reason: "client_mismatch" };
  if (login.serverName !== input.serverName) return { ok: false, reason: "server_mismatch" };
  // A deleted key can stay readable for a while in KV, so the record has the last word.
  if (presentedHash !== login.currentHash && presentedHash !== login.previousHash) {
    return { ok: false, reason: "retired" };
  }
  if (login.codeFingerprint !== input.codeFingerprint) {
    await kv.delete(`${LOGIN_KEY_PREFIX}${loginId}`);
    return { ok: false, reason: "code_changed" };
  }

  return { ok: true, loginId, presentedHash, login };
}

/**
 * Issues the next refresh token for a checked login and restarts its lifetime. The
 * presented token stays usable until the new one is used, in case the reply is lost.
 */
export async function rotateRefreshLogin(
  kv: KVNamespace,
  check: Extract<RefreshCheck, { ok: true }>,
  input: RotateRefreshLoginInput,
): Promise<string> {
  const now = input.now ?? Date.now();
  const { loginId, presentedHash, login } = check;
  const retired = presentedHash === login.currentHash ? login.previousHash : login.currentHash;

  const rawToken = randomBase64UrlToken(32);
  const hash = await sha256Base64Url(rawToken);

  const next: RefreshLogin = {
    ...login,
    currentHash: hash,
    previousHash: presentedHash,
    lastRenewedAt: now,
    expiresAt: now + input.ttlSeconds * 1000,
  };

  // Order matters: a partial failure must leave the presented token usable, so the
  // retired key is deleted only after the record points at the new one.
  const options = { expirationTtl: input.ttlSeconds };
  await kv.put(`${REFRESH_KEY_PREFIX}${hash}`, loginId, options);
  await kv.put(`${REFRESH_KEY_PREFIX}${presentedHash}`, loginId, options);
  await kv.put(`${LOGIN_KEY_PREFIX}${loginId}`, JSON.stringify(next), options);
  if (retired !== undefined) await kv.delete(`${REFRESH_KEY_PREFIX}${retired}`);

  return rawToken;
}
