// The MCP client's handling of what can come back from a Site, driven with a
// stub fetch so each answer is exact.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { test } from "node:test";

import { createMcpClient, endpointProblem, McpError } from "../src/mcp-client.mjs";
import { PASSWORD } from "./fake-mcp-server.mjs";

const ENDPOINT = "https://site.example/mcp";
const BIN = path.resolve(import.meta.dirname, "../bin/wpx-astro.mjs");

/** A fetch that answers every request with `status` and `body` (a string, or JSON). */
function answering(status, body, headers = { "content-type": "application/json" }) {
  return async (_url, init) => {
    const id = JSON.parse(init.body).id;
    const text = typeof body === "function" ? JSON.stringify(body(id)) : typeof body === "string" ? body : JSON.stringify(body);
    return new Response(text, { status, headers });
  };
}

async function refusal(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail("the call did not fail");
}

test("endpointProblem accepts https and localhost http, and names what is wrong otherwise", () => {
  assert.equal(endpointProblem("https://site.example/mcp"), null);
  assert.equal(endpointProblem("http://127.0.0.1:8080/mcp"), null);
  assert.match(endpointProblem("http://site.example/mcp"), /must use https/);
  assert.match(endpointProblem("https://@site.example/mcp"), /credentials/);
  assert.match(endpointProblem("https://u:p@site.example/mcp"), /credentials/);
  assert.match(endpointProblem("https://site.example/mcp#x"), /fragment/);
  assert.match(endpointProblem("site.example/mcp"), /not a valid URL/);
  assert.match(endpointProblem(42), /must be a URL/);
  assert.throws(() => createMcpClient({ endpoint: "nope", presentation: PASSWORD }), error => error instanceof McpError && error.kind === "config");
});

test("a JSON-RPC error is a protocol error carrying its code", async () => {
  const client = createMcpClient({ endpoint: ENDPOINT, presentation: PASSWORD, fetch: answering(200, id => ({ jsonrpc: "2.0", id, error: { code: -32602, message: "bad params" } })) });
  const error = await refusal(client.callTool("core__create_post", {}));
  assert.equal(error.kind, "protocol");
  assert.equal(error.code, -32602);
  assert.equal(error.message, "bad params");
});

test("a 502 with a body that is not JSON is a protocol error naming the status", async () => {
  const client = createMcpClient({ endpoint: ENDPOINT, presentation: PASSWORD, fetch: answering(502, "<html>Bad Gateway</html>", { "content-type": "text/html" }) });
  const error = await refusal(client.callTool("core__create_post", {}));
  assert.equal(error.kind, "protocol");
  assert.equal(error.code, "unexpected_response");
  assert.match(error.message, /HTTP 502/);
});

test("an answer for another request id is refused", async () => {
  const client = createMcpClient({ endpoint: ENDPOINT, presentation: PASSWORD, fetch: answering(200, id => ({ jsonrpc: "2.0", id: id + 1, result: {} })) });
  assert.equal((await refusal(client.callTool("core__create_post", {}))).code, "unexpected_response");
});

test("an idempotency conflict is an admission error that keeps its code and retry disposition", async () => {
  const conflict = { content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "idempotency_conflict", message: "A different operation was already executed with this idempotency key.", retryDisposition: "no_retry" }) }], isError: true };
  const client = createMcpClient({ endpoint: ENDPOINT, presentation: PASSWORD, fetch: answering(200, id => ({ jsonrpc: "2.0", id, result: conflict })) });
  const error = await refusal(client.callTool("core__create_post", {}));
  assert.equal(error.kind, "admission");
  assert.equal(error.code, "idempotency_conflict");
  assert.equal(error.retryDisposition, "no_retry");
});

test("a Site that does not answer in time is a transport error", async () => {
  const hanging = (_url, init) => new Promise((_resolve, reject) => {
    init.signal.addEventListener("abort", () => reject(init.signal.reason));
  });
  const client = createMcpClient({ endpoint: ENDPOINT, presentation: PASSWORD, fetch: hanging, timeoutMs: 50 });
  // AbortSignal.timeout does not keep the process alive by itself.
  const keepAlive = setInterval(() => {}, 1000);
  let error;
  try {
    error = await refusal(client.callTool("core__create_post", {}));
  } finally {
    clearInterval(keepAlive);
  }
  assert.equal(error.kind, "transport");
  assert.equal(error.code, "network_error");
});

test("the bin entry prints usage for --help and -h and exits 0, and exits 2 with no command", () => {
  for (const flag of ["--help", "-h"]) {
    const out = execFileSync(process.execPath, [BIN, flag], { encoding: "utf8", env: {} });
    assert.match(out, /^Usage: wpx-astro /m);
  }
  let status = 0;
  try {
    execFileSync(process.execPath, [BIN], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: {} });
  } catch (error) {
    status = error.status;
  }
  assert.equal(status, 2);
});
