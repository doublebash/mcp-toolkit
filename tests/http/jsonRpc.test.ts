import { describe, expect, it } from "vitest";
import { createMcpRouter } from "../../src/http/jsonRpc.js";

async function callTool(result: unknown): Promise<string> {
  const app = createMcpRouter<object>({
    serverName: "t",
    serverVersion: "1",
    protocolVersions: ["2025-03-26"],
    defaultProtocolVersion: "2025-03-26",
    toolDefinitions: [],
    dispatch: async () => result,
  });
  const res = await app.request("/mcp", {
    method: "POST",
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x" } }),
  });
  const body = (await res.json()) as { result: { content: Array<{ text: string }> } };
  return body.result.content[0]!.text;
}

describe("tools/call result text", () => {
  it("passes a string through without encoding it again", async () => {
    expect(await callTool('Saved:\n{"id":"1"}')).toBe('Saved:\n{"id":"1"}');
  });

  it("serialises anything else as JSON", async () => {
    expect(JSON.parse(await callTool({ id: "1" }))).toEqual({ id: "1" });
  });
});
