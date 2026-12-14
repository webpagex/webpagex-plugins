// A small client for WebpageX's MCP endpoint (profile 2026-07-28, stateless
// Streamable HTTP). Every request is a single JSON-RPC POST that carries the
// protocol version and client capabilities in `_meta`, mirrors them in the
// MCP-Protocol-Version / Mcp-Method / Mcp-Name headers, and authenticates with
// an Agent Application Password as a Bearer token. The client keeps no
// session. It sends no Origin header: the endpoint only accepts its own origin.

export const MCP_PROFILE = "2026-07-28";
export const CLIENT_INFO = Object.freeze({ name: "wpx-astro", version: "0.1.0" });

const PRESENTATION = /^v1\.[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/;

/** A refusal before any Tool ran: HTTP status, JSON-RPC error, or an `isError` admission result. */
export class McpError extends Error {
  constructor(kind, code, message, { status = null, retryDisposition = null } = {}) {
    super(message);
    this.name = "McpError";
    this.kind = kind;
    this.code = code;
    this.status = status;
    this.retryDisposition = retryDisposition;
  }
}

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

async function readLimited(response) {
  const chunks = [];
  let size = 0;
  if (response.body === null) return "";
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > MAX_RESPONSE_BYTES) throw new McpError("protocol", "response_too_large", "the Site's answer is larger than 8 MiB");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** True when `value` has the shape of an Application Password presentation. */
export function isPresentation(value) {
  return typeof value === "string" && PRESENTATION.test(value);
}

function headerValue(value) {
  // Header values must be visible ASCII; anything else goes base64-encoded.
  return /^[\x20-\x7e]*$/.test(value) ? value : `=?base64?${Buffer.from(value, "utf8").toString("base64")}?=`;
}

/**
 * Why `endpoint` cannot be the Site's MCP URL, or null when it can: it must be
 * an absolute https URL (http only for localhost) with no user information,
 * not even an empty one, and no fragment.
 */
export function endpointProblem(endpoint) {
  if (typeof endpoint !== "string") return "the MCP endpoint must be a URL";
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    return "the MCP endpoint is not a valid URL";
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname))) {
    return "the MCP endpoint must use https (http is allowed only for localhost)";
  }
  // new URL drops an empty user part, so look for "@" in the authority itself.
  if (url.username || url.password || /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*@/.test(endpoint.trim())) return "the MCP endpoint must not contain credentials";
  if (endpoint.includes("#")) return "the MCP endpoint must not contain a fragment";
  return null;
}

/**
 * @param {{ endpoint: string, presentation: string, fetch?: typeof fetch, timeoutMs?: number }} options
 */
export function createMcpClient({ endpoint, presentation, fetch: fetchImpl = globalThis.fetch, timeoutMs = 60_000 }) {
  const problem = endpointProblem(endpoint);
  if (problem) throw new McpError("config", "insecure_endpoint", problem);
  const url = new URL(endpoint);
  if (!isPresentation(presentation)) {
    throw new McpError("config", "invalid_credential", "the Application Password does not have the v1.<id>.<secret> form");
  }
  let nextId = 1;

  async function request(method, params = {}, name = null) {
    const id = nextId;
    nextId += 1;
    const headers = {
      "content-type": "application/json",
      accept: "application/json",
      authorization: `Bearer ${presentation}`,
      "mcp-protocol-version": MCP_PROFILE,
      "mcp-method": method,
    };
    if (name !== null) headers["mcp-name"] = headerValue(name);
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      params: {
        ...params,
        _meta: {
          "io.modelcontextprotocol/protocolVersion": MCP_PROFILE,
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
        },
      },
    });
    let response;
    try {
      response = await fetchImpl(url, { method: "POST", headers, body, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    } catch (error) {
      throw new McpError("transport", "network_error", `could not reach ${url.origin}: ${error.message}`);
    }
    let text;
    try {
      text = await readLimited(response);
    } catch (error) {
      if (error instanceof McpError) throw error;
      throw new McpError("transport", "network_error", `the answer from ${url.origin} was cut off: ${error.message}`);
    }
    let payload = null;
    try {
      payload = text === "" ? null : JSON.parse(text);
    } catch {
      // Not JSON; reported below by status.
    }
    if (response.status === 401) throw new McpError("auth", "unauthorized", "the Application Password was not accepted", { status: 401 });
    if (response.status === 409 && payload?.error === "site_unavailable") {
      throw new McpError("site", "site_unavailable", "the credential's Site is not active", { status: 409 });
    }
    if (payload?.jsonrpc === "2.0" && payload.error) {
      throw new McpError("protocol", payload.error.code, payload.error.message ?? "JSON-RPC error", { status: response.status });
    }
    if (!response.ok || payload?.jsonrpc !== "2.0" || payload.id !== id || payload.result === undefined) {
      throw new McpError("protocol", "unexpected_response", `unexpected response from ${url.origin} (HTTP ${response.status})`, { status: response.status });
    }
    return payload.result;
  }

  return {
    /**
     * Calls a Tool and returns its structured result: an object whose
     * `resultType` is completed, conflict, denied or failed. Admission errors,
     * which carry `isError` and no structured content, are thrown.
     */
    callTool: async (name, args) => {
      const result = await request("tools/call", { name, arguments: args }, name);
      const text = result?.content?.find(part => part?.type === "text")?.text;
      if (result?.isError === true && result.structuredContent === undefined) {
        let detail = {};
        try {
          detail = JSON.parse(text ?? "{}");
        } catch {
          // Leave the detail empty.
        }
        throw new McpError("admission", detail.code ?? "tool_error", detail.message ?? `${name} was refused`, {
          retryDisposition: detail.retryDisposition ?? null,
        });
      }
      let value = result?.structuredContent;
      if (value === undefined && text !== undefined) {
        try {
          value = JSON.parse(text);
        } catch {
          value = undefined;
        }
      }
      if (value === null || typeof value !== "object" || typeof value.resultType !== "string") {
        throw new McpError("protocol", "unexpected_response", `${name} returned no structured result`);
      }
      return value;
    },
  };
}
