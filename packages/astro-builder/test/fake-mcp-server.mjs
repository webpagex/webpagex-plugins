// An in-process stand-in for a WebpageX Site's /mcp endpoint, written for
// these tests from the documented contract (profile 2026-07-28). It is strict
// about the request shape, so a client that drifts from the contract fails
// here instead of against a real Site.

import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";

export const PROFILE = "2026-07-28";
export const SITE_ID = "019b0000-0000-7000-8000-000000000001";
export const PASSWORD = `v1.019b0000-0000-7000-8000-0000000000aa.${"A".repeat(43)}`;

let counter = 0x100;
function uuid() {
  counter += 1;
  return `019b0000-0000-7000-8000-${counter.toString(16).padStart(12, "0")}`;
}

function digest(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function toolResult(value, isError = false) {
  return { content: [{ type: "text", text: JSON.stringify(value) }], structuredContent: value, ...(isError ? { isError: true } : {}) };
}

function admissionError(code, message, retryDisposition = "no_retry") {
  return { content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code, message, retryDisposition }) }], isError: true };
}

/**
 * Starts the fake Site. `hooks.beforeTool(name, args)` may return a tool
 * result (to inject a failure) or a { status, body } HTTP reply.
 */
export async function startFakeSite(hooks = {}) {
  const posts = new Map();
  const replays = new Map();
  const calls = [];
  const protocolErrors = [];

  const handleTool = (name, args) => {
    const injected = hooks.beforeTool?.(name, args, { posts });
    if (injected !== undefined) return injected;
    // Core hides a Tool from a credential bound to another Site.
    if (args.siteId !== SITE_ID) return admissionError("tool_not_found", "Tool not found.");
    if (typeof args.idempotencyKey !== "string" || !/^[A-Za-z0-9._~-]{16,128}$/.test(args.idempotencyKey)) return admissionError("invalid_input", "bad idempotencyKey");
    const replayKey = `${name} ${args.idempotencyKey}`;
    const fingerprint = digest(args);
    const replay = replays.get(replayKey);
    if (replay) {
      if (replay.fingerprint !== fingerprint) return admissionError("idempotency_conflict", "A different operation was already executed with this idempotency key.");
      return replay.result;
    }
    let result;
    if (name === "core__create_post") {
      const postId = uuid();
      posts.set(postId, { version: 1, args, status: "draft" });
      result = toolResult({ resultType: "completed", correlationId: uuid(), postId, version: 1, links: [{ uri: `webpagex://posts/${postId}` }] });
    } else if (name === "core__save_post" || (name === "core__publish_post" && args.postId)) {
      const post = posts.get(args.postId);
      if (!post) return toolResult({ resultType: "failed", correlationId: uuid(), error: { code: "post_not_found", message: "The Post was not found.", retryDisposition: "do_not_retry" } }, true);
      if (post.version !== args.expectedVersion) {
        return toolResult({ resultType: "conflict", correlationId: uuid(), error: { code: "version_conflict", message: "the Post has a newer version", retryDisposition: "retry_after_refresh" } }, true);
      }
      const changed = digest(post.args.body) !== digest(args.body) || post.args.slug !== args.slug;
      if (changed) {
        post.version += 1;
        post.args = { ...post.args, ...args };
      }
      if (name === "core__save_post") {
        result = toolResult({ resultType: "completed", correlationId: uuid(), post: { disposition: changed ? "updated" : "unchanged", postId: args.postId, version: post.version }, links: {} });
      } else {
        result = publishResult(args.postId, post, changed, hooks.publication);
      }
    } else if (name === "core__publish_post") {
      const postId = uuid();
      const post = { version: 1, args, status: "draft" };
      posts.set(postId, post);
      result = publishResult(postId, post, true, hooks.publication);
    } else {
      return admissionError("tool_not_found", "No such tool.");
    }
    replays.set(replayKey, { fingerprint, result });
    return result;
  };

  const publishResult = (postId, post, changed, publication = () => ({ disposition: "allow", intendedPublicationId: uuid(), workflowRunId: uuid() })) => {
    const decision = publication(postId, post);
    if (decision.disposition === "allow") post.status = "publish";
    return toolResult({
      resultType: "completed",
      correlationId: uuid(),
      result: {
        postId,
        version: post.version,
        slug: post.args.slug,
        locale: post.args.locale,
        saveDisposition: changed ? "updated" : "unchanged",
        snapshot: { kind: "candidate", publicContentDigest: { profile: "x", algorithm: "sha-256", digest: "A".repeat(43) }, evidenceDigest: { profile: "x", algorithm: "sha-256", digest: "A".repeat(43) }, targetId: postId },
        publication: decision,
      },
      links: {},
    });
  };

  const server = createServer((request, response) => {
    let raw = "";
    request.setEncoding("utf8");
    request.on("data", chunk => { raw += chunk; });
    request.on("end", () => {
      const reply = (status, body, headers = {}) => {
        response.writeHead(status, { "content-type": "application/json", ...headers });
        response.end(JSON.stringify(body));
      };
      const reject = (code, message) => {
        protocolErrors.push(message);
        reply(400, { jsonrpc: "2.0", id: null, error: { code, message } });
      };
      if (request.method !== "POST" || request.url !== "/mcp") return reply(404, { error: "not_found" });
      if (request.headers.origin !== undefined) return reply(403, { error: "origin_not_allowed" });
      if (request.headers.authorization !== `Bearer ${PASSWORD}`) return reply(401, { error: "Unauthorized" });
      if (!String(request.headers["content-type"]).startsWith("application/json")) return reject(-32020, "content-type");
      let message;
      try {
        message = JSON.parse(raw);
      } catch {
        return reject(-32700, "parse error");
      }
      const meta = message?.params?._meta ?? {};
      if (message.jsonrpc !== "2.0" || message.id === undefined) return reject(-32600, "not a JSON-RPC request");
      if (meta["io.modelcontextprotocol/protocolVersion"] !== PROFILE || request.headers["mcp-protocol-version"] !== PROFILE) return reject(-32022, "protocol version");
      if (typeof meta["io.modelcontextprotocol/clientCapabilities"] !== "object") return reject(-32020, "client capabilities");
      if (request.headers["mcp-method"] !== message.method) return reject(-32020, "Mcp-Method");
      if (message.method === "tools/call" && request.headers["mcp-name"] !== message.params.name) return reject(-32020, "Mcp-Name");
      const http = hooks.beforeHttp?.(message);
      if (http !== undefined) return reply(http.status, http.body, http.headers);
      if (message.method === "server/discover") return reply(200, { jsonrpc: "2.0", id: message.id, result: { serverInfo: { name: "fake-webpagex" } } });
      if (message.method !== "tools/call") return reply(200, { jsonrpc: "2.0", id: message.id, error: { code: -32601, message: "method not found" } });
      const { name, arguments: args } = message.params;
      calls.push({ name, args });
      const result = handleTool(name, args);
      const lost = hooks.afterTool?.(name, args);
      if (lost !== undefined) return reply(lost.status, lost.body);
      return reply(200, { jsonrpc: "2.0", id: message.id, result });
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    endpoint: `http://127.0.0.1:${port}/mcp`,
    posts,
    calls,
    protocolErrors,
    close: () => new Promise(resolve => server.close(resolve)),
    newId: randomUUID,
  };
}
