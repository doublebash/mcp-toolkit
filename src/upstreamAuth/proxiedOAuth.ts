import { z } from "zod";
import { decryptAtRest, encryptAtRest } from "../crypto/encryption.js";
import { ToolError } from "../errors/ToolError.js";
import { log } from "../log/log.js";

const DEFAULT_REFRESH_SKEW_MS = 5 * 60 * 1000;
/** Well inside the lock TTL, so a hung upstream cannot outlive the lock. */
const REFRESH_TIMEOUT_MS = 15_000;
const DEFAULT_REFRESH_LOCK_TTL_S = 60;
const DEFAULT_REFRESH_LOCK_BACKOFF_MS = 200;
const DEFAULT_REFRESH_LOCK_MAX_ATTEMPTS = 25;

export const tokenDataSchema = z
  .object({
    access_token: z.string().min(1),
    refresh_token: z.string().min(1),
    expires_at: z.number().int().nonnegative(),
  })
  .passthrough();

export type TokenData = z.infer<typeof tokenDataSchema>;

export interface ProxiedOAuthStoreOptions {
  /** KV namespace handle. */
  kv: KVNamespace;
  /** KV key where encrypted token JSON is stored (e.g. 'xero_tokens'). */
  tokensKey: string;
  /** Secret used to derive the AES-GCM key. The CALLER is responsible for choosing a long-lived one. */
  encryptionSecret: string;
  /** Namespace for HKDF salt — keeps per-server keys distinct (e.g. 'xero-mcp-v1'). */
  encryptionNamespace: string;
  /** Endpoint to call for `grant_type=refresh_token`. */
  refreshEndpoint: string;
  /** Builds the refresh-request body. */
  refreshBody: (refreshToken: string) => URLSearchParams | Record<string, string>;
  /** Optional extra headers (e.g. Basic auth header for confidential clients). */
  refreshHeaders?: () => Record<string, string>;
  /** How early to refresh before the token expires. Default 5 min. */
  refreshSkewMs?: number;
  /** TTL (s) of the KV-backed refresh lock. Default 60s. */
  refreshLockTtlSeconds?: number;
  /** Backoff (ms) between lock-acquisition retries. Default 200ms. */
  refreshLockBackoffMs?: number;
  /** Max lock-acquisition attempts. Default 25 (~5s). */
  refreshLockMaxAttempts?: number;
  /** Optional callback to revoke the upstream refresh token (e.g. RFC 7009 /revoke). */
  revokeUpstream?: (refreshToken: string) => Promise<void>;
  /** Name used in error messages shown to the model (e.g. 'Xero'). Default 'upstream'. */
  upstreamName?: string;
  /**
   * What to do when the refresh lock can't be taken within `refreshLockMaxAttempts`.
   * 'throw' (default) fails the call. 'refresh' refreshes anyway, without the lock: use it
   * only for upstreams that accept the previous refresh token for a while after rotating it
   * (Xero allows 30 minutes), since two callers may then refresh at once.
   */
  onLockTimeout?: "throw" | "refresh";
}

export interface ProxiedOAuthStore {
  saveTokens(tokens: TokenData): Promise<void>;
  getTokens(): Promise<TokenData | null>;
  getValidAccessToken(): Promise<string>;
  clearTokens(): Promise<void>;
}

function lockKey(tokensKey: string): string {
  return `${tokensKey}:refresh-lock`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function createProxiedOAuthStore(options: ProxiedOAuthStoreOptions): ProxiedOAuthStore {
  const refreshSkewMs = options.refreshSkewMs ?? DEFAULT_REFRESH_SKEW_MS;
  const lockTtl = options.refreshLockTtlSeconds ?? DEFAULT_REFRESH_LOCK_TTL_S;
  const lockBackoff = options.refreshLockBackoffMs ?? DEFAULT_REFRESH_LOCK_BACKOFF_MS;
  const lockMaxAttempts = options.refreshLockMaxAttempts ?? DEFAULT_REFRESH_LOCK_MAX_ATTEMPTS;
  const REFRESH_LOCK_KEY = lockKey(options.tokensKey);
  const upstreamName = options.upstreamName ?? "upstream";

  function notAuthenticated(): ToolError {
    return new ToolError({
      userMessage: `${upstreamName} is not connected. Re-authorise the connection.`,
      internalMessage: "upstream not authenticated",
      status: 401,
      upstreamName,
    });
  }

  async function saveTokens(tokens: TokenData): Promise<void> {
    const ciphertext = await encryptAtRest(
      JSON.stringify(tokens),
      options.encryptionSecret,
      options.encryptionNamespace,
    );
    await options.kv.put(options.tokensKey, ciphertext);
  }

  // Unreadable tokens are left in place: a wrong or missing secret is recoverable by
  // restoring it, and a new sign-in overwrites them. Deleting here would turn a config
  // slip into a lost connection.
  async function getTokens(): Promise<TokenData | null> {
    const raw = await options.kv.get(options.tokensKey);
    if (!raw) return null;
    try {
      const plaintext = await decryptAtRest(raw, options.encryptionSecret, options.encryptionNamespace);
      const parsed = tokenDataSchema.safeParse(JSON.parse(plaintext));
      if (parsed.success) return parsed.data;
      log.warn("stored_tokens_unreadable", { tokensKey: options.tokensKey, reason: "invalid_shape" });
      return null;
    } catch {
      log.warn("stored_tokens_unreadable", { tokensKey: options.tokensKey, reason: "decrypt_failed" });
      return null;
    }
  }

  async function clearTokens(): Promise<void> {
    const existing = await getTokens();
    if (existing && options.revokeUpstream) {
      try {
        await options.revokeUpstream(existing.refresh_token);
      } catch {
        // best-effort
      }
    }
    await options.kv.delete(options.tokensKey).catch(() => {});
  }

  async function acquireLock(token: string): Promise<boolean> {
    const existing = await options.kv.get(REFRESH_LOCK_KEY);
    // KV is eventually consistent, so the read-back below can miss a lock this caller
    // just wrote. Recognise our own lock on the next attempt instead of waiting on it.
    if (existing === token) return true;
    if (existing) return false;
    await options.kv.put(REFRESH_LOCK_KEY, token, { expirationTtl: lockTtl });
    // Verify-after-put: read it back to confirm we own it (best-effort CAS on last-write-wins KV).
    const confirmed = await options.kv.get(REFRESH_LOCK_KEY);
    return confirmed === token;
  }

  async function releaseLock(token: string): Promise<void> {
    const existing = await options.kv.get(REFRESH_LOCK_KEY);
    if (existing === token) {
      await options.kv.delete(REFRESH_LOCK_KEY).catch(() => {});
    }
  }

  async function performRefresh(current: TokenData): Promise<TokenData> {
    const bodyInput = options.refreshBody(current.refresh_token);
    const body =
      bodyInput instanceof URLSearchParams
        ? bodyInput
        : new URLSearchParams(bodyInput);
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      ...(options.refreshHeaders ? options.refreshHeaders() : {}),
    };
    let response: Response;
    try {
      response = await fetch(options.refreshEndpoint, {
        method: "POST",
        headers,
        body,
        signal: AbortSignal.timeout(REFRESH_TIMEOUT_MS),
      });
    } catch (cause) {
      throw new ToolError({
        userMessage: `${upstreamName} could not be reached to renew its sign-in. Try again.`,
        internalMessage: `token refresh: ${cause instanceof Error ? cause.message : String(cause)}`,
        status: 504,
        upstreamName,
      });
    }
    if (!response.ok) {
      throw new ToolError({
        userMessage: `${upstreamName} refused to renew its sign-in (HTTP ${response.status}). Try again; if it keeps failing, re-authorise the connection.`,
        internalMessage: `token refresh failed: ${response.status}`,
        status: response.status === 400 || response.status === 401 ? 401 : 502,
        upstreamName,
      });
    }
    const data = (await response.json()) as Record<string, unknown>;
    const accessToken = data["access_token"];
    if (typeof accessToken !== "string") {
      throw new ToolError({
        userMessage: `${upstreamName} sent an unusable sign-in renewal. Try again.`,
        internalMessage: "token refresh: missing access_token",
        status: 502,
        upstreamName,
      });
    }
    const newRefreshToken =
      typeof data["refresh_token"] === "string" && (data["refresh_token"] as string).length > 0
        ? (data["refresh_token"] as string)
        : current.refresh_token;
    const expiresInRaw = data["expires_in"];
    const expiresIn = typeof expiresInRaw === "number" ? expiresInRaw : 1800;
    const next: TokenData = {
      ...current,
      access_token: accessToken,
      refresh_token: newRefreshToken,
      expires_at: Date.now() + expiresIn * 1000,
    };
    await saveTokens(next);
    return next;
  }

  async function getValidAccessToken(): Promise<string> {
    const tokens = await getTokens();
    if (!tokens) throw notAuthenticated();

    if (Date.now() < tokens.expires_at - refreshSkewMs) {
      return tokens.access_token;
    }

    const lockToken = crypto.randomUUID();
    let attempts = 0;
    while (attempts < lockMaxAttempts) {
      if (await acquireLock(lockToken)) {
        try {
          const fresh = await getTokens();
          if (!fresh) throw notAuthenticated();
          if (Date.now() < fresh.expires_at - refreshSkewMs) {
            return fresh.access_token;
          }
          const refreshed = await performRefresh(fresh);
          return refreshed.access_token;
        } finally {
          await releaseLock(lockToken);
        }
      }
      attempts += 1;
      await sleep(lockBackoff);
      const polled = await getTokens();
      if (polled && Date.now() < polled.expires_at - refreshSkewMs) {
        return polled.access_token;
      }
    }
    log.warn("refresh_lock_timeout", {
      tokensKey: options.tokensKey,
      attempts,
      action: options.onLockTimeout ?? "throw",
    });
    if (options.onLockTimeout === "refresh") {
      const current = await getTokens();
      if (!current) throw notAuthenticated();
      if (Date.now() < current.expires_at - refreshSkewMs) return current.access_token;
      return (await performRefresh(current)).access_token;
    }
    throw new ToolError({
      userMessage: `${upstreamName} sign-in renewal is busy. Wait a minute and try again.`,
      internalMessage: "token refresh: could not acquire lock",
      status: 503,
      upstreamName,
    });
  }

  return { saveTokens, getTokens, getValidAccessToken, clearTokens };
}
