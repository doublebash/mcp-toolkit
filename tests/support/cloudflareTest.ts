// Node stand-in for the `cloudflare:test` module, used only by vitest.node.config.ts.
// The Workers test pool does not start on the maintainer's Mac, so this provides an
// in-memory KV with just the operations the OAuth code and tests use. CI still runs
// the real pool.

interface Entry {
  value: string;
  expiresAt?: number; // Unix ms
}

const store = new Map<string, Entry>();

function read(key: string): Entry | undefined {
  const entry = store.get(key);
  if (entry?.expiresAt !== undefined && entry.expiresAt <= Date.now()) {
    store.delete(key);
    return undefined;
  }
  return entry;
}

const kv = {
  async get(key: string): Promise<string | null> {
    return read(key)?.value ?? null;
  },

  async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
    const ttl = options?.expirationTtl;
    store.set(key, ttl === undefined ? { value } : { value, expiresAt: Date.now() + ttl * 1000 });
  },

  async delete(key: string): Promise<void> {
    store.delete(key);
  },

  async list(options?: { prefix?: string }) {
    const prefix = options?.prefix ?? "";
    const keys = [...store.keys()]
      .filter((name) => name.startsWith(prefix) && read(name) !== undefined)
      .sort()
      .map((name) => ({ name }));
    return { keys, list_complete: true as const };
  },
};

export const env: { TEST_KV: KVNamespace } = { TEST_KV: kv as unknown as KVNamespace };
