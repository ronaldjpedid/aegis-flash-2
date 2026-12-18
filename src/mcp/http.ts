import {
  createMcpHandler,
  hostHeaderValidationResponse,
  localhostAllowedHostnames,
  localhostAllowedOrigins,
  originValidationResponse,
} from "@modelcontextprotocol/server";
import {
  isLoopbackHost,
  loadMcpConfiguration,
  type McpConfiguration,
} from "./config.ts";
import { createAegisMcpServer } from "./server.ts";

function equalSecret(actual: string, expected: string): boolean {
  const actualBytes = new TextEncoder().encode(actual);
  const expectedBytes = new TextEncoder().encode(expected);
  let difference = actualBytes.length ^ expectedBytes.length;
  const length = Math.max(actualBytes.length, expectedBytes.length);
  for (let index = 0; index < length; index++) {
    difference |= (actualBytes[index] ?? 0) ^ (expectedBytes[index] ?? 0);
  }
  actualBytes.fill(0);
  expectedBytes.fill(0);
  return difference === 0;
}

export interface AegisHttpHandler {
  fetch(request: Request): Promise<Response>;
  close(): Promise<void>;
}

export function createAegisHttpHandler(
  config: McpConfiguration,
  delegate?: AegisHttpHandler,
): AegisHttpHandler {
  const loopback = isLoopbackHost(config.host);
  if (!loopback && !config.token) {
    throw new Error(
      "Remote HTTP MCP requires AEGIS_MCP_TOKEN; bind to loopback or configure authentication",
    );
  }
  if (!loopback && config.token && config.token.length < 32) {
    throw new Error(
      "Remote AEGIS_MCP_TOKEN must contain at least 32 characters",
    );
  }
  if (!loopback && config.allowedHosts.length === 0) {
    throw new Error("Remote HTTP MCP requires AEGIS_MCP_ALLOWED_HOSTS");
  }

  const allowedHosts = config.allowedHosts.length > 0
    ? config.allowedHosts
    : localhostAllowedHostnames();
  const allowedOrigins = config.allowedOrigins.length > 0
    ? config.allowedOrigins
    : loopback
    ? localhostAllowedOrigins()
    : [];
  const mcpHandler = delegate ??
    createMcpHandler(() => createAegisMcpServer(config));
  const maxRequestBytes =
    Math.ceil((config.maxByteArrayBytes + 1024 * 1024) * 4 / 3) + 64 * 1024;

  return {
    fetch: (request: Request) =>
      handleRequest(
        request,
        allowedHosts,
        allowedOrigins,
        config.token,
        maxRequestBytes,
        mcpHandler,
      ),
    close: () => mcpHandler.close(),
  };
}

async function cancelUnreadBody(request: Request): Promise<void> {
  const body = request.body;
  if (!body || request.bodyUsed) return;
  try {
    await body.cancel();
  } catch {
    // Cancellation is best-effort and must not replace the rejection response.
  }
}

async function boundedRequestBody(
  request: Request,
  maxRequestBytes: number,
): Promise<Uint8Array | undefined> {
  if (!request.body) return undefined;
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const declaredLength = Number(contentLength);
    if (
      !/^\d+$/.test(contentLength) || !Number.isSafeInteger(declaredLength) ||
      declaredLength < 0
    ) {
      throw new TypeError("Invalid Content-Length header");
    }
    if (declaredLength > maxRequestBytes) {
      throw new RangeError(
        "MCP request exceeds the configured request-body limit",
      );
    }
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxRequestBytes) {
        value.fill(0);
        throw new RangeError(
          "MCP request exceeds the configured request-body limit",
        );
      }
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel(error).catch(() => undefined);
    for (const chunk of chunks) chunk.fill(0);
    throw error;
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
    chunk.fill(0);
  }
  return body;
}

async function handleRequest(
  request: Request,
  allowedHosts: string[],
  allowedOrigins: string[],
  token: string | undefined,
  maxRequestBytes: number,
  mcpHandler: Pick<ReturnType<typeof createMcpHandler>, "fetch">,
): Promise<Response> {
  const hostError = hostHeaderValidationResponse(request, allowedHosts);
  if (hostError) {
    await cancelUnreadBody(request);
    return hostError;
  }
  const originError = originValidationResponse(request, allowedOrigins);
  if (originError) {
    await cancelUnreadBody(request);
    return originError;
  }

  if (token) {
    const authorization = request.headers.get("authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(authorization);
    if (
      !match || match[1].length > 4096 || !equalSecret(match[1], token)
    ) {
      await cancelUnreadBody(request);
      return new Response("Unauthorized", {
        status: 401,
        headers: { "www-authenticate": "Bearer" },
      });
    }
  }
  let body: Uint8Array | undefined;
  try {
    body = await boundedRequestBody(request, maxRequestBytes);
  } catch (error) {
    await cancelUnreadBody(request);
    const status = error instanceof RangeError ? 413 : 400;
    return new Response(
      error instanceof Error ? error.message : "Invalid request body",
      { status },
    );
  }
  try {
    const boundedRequest = body === undefined
      ? request
      : new Request(request.url, {
        method: request.method,
        headers: request.headers,
        body: body.buffer as ArrayBuffer,
        signal: request.signal,
      });
    return await mcpHandler.fetch(boundedRequest);
  } finally {
    body?.fill(0);
  }
}

if (import.meta.main) {
  const config = loadMcpConfiguration();
  const mcpHandler = createAegisHttpHandler(config);
  const loopback = isLoopbackHost(config.host);
  const abortController = new AbortController();
  const httpServer = Deno.serve({
    hostname: config.host,
    port: config.port,
    signal: abortController.signal,
  }, mcpHandler.fetch);

  console.error(`AEGIS Flash MCP listening on ${config.host}:${config.port}`);
  console.error(`Filesystem mode: ${config.filesystemMode}`);
  if (!loopback) {
    console.error(
      "Remote HTTP MCP must be deployed behind TLS and protected by its bearer token.",
    );
  }

  Deno.addSignalListener("SIGINT", () => {
    abortController.abort();
    void mcpHandler.close();
  });
  Deno.addSignalListener("SIGTERM", () => {
    abortController.abort();
    void mcpHandler.close();
  });
  await httpServer.finished;
}
