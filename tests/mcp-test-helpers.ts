import {
  InMemoryTransport,
  LATEST_PROTOCOL_VERSION,
} from "@modelcontextprotocol/server";
import {
  type FlashIdentityMaterial,
  generateFlashIdentity,
} from "../src/identity.ts";
import type { McpConfiguration } from "../src/mcp/config.ts";
import { createAegisMcpServer } from "../src/mcp/server.ts";
import { assert, assertEquals } from "./helpers.ts";

export type RpcReply = Record<string, unknown>;
export type ToolName =
  | "generate_identity"
  | "verify_identity"
  | "encrypt"
  | "decrypt";

export interface Workflow {
  root: string;
  outside: string;
  call: (
    name: ToolName,
    args: Record<string, unknown>,
  ) => Promise<RpcReply>;
  own: (bytes: Uint8Array) => Uint8Array;
  identity: () => Promise<FlashIdentityMaterial>;
}

export function objectValue(value: unknown): Record<string, unknown> {
  assert(
    value !== null && typeof value === "object" && !Array.isArray(value),
    "Expected an object in the MCP response",
  );
  return value as Record<string, unknown>;
}

export function stringValue(value: unknown): string {
  assert(typeof value === "string", "Expected a string in the MCP response");
  return value;
}

function toolResult(reply: RpcReply): Record<string, unknown> {
  assertEquals(reply.jsonrpc, "2.0");
  assert(!("error" in reply), "Unexpected JSON-RPC error");
  return objectValue(reply.result);
}

function resultText(result: Record<string, unknown>): string {
  const content = result.content;
  assert(Array.isArray(content), "MCP result must contain content");
  assertEquals(content.length, 1, "Expected one MCP content item");
  const item = objectValue(content[0]);
  assertEquals(item.type, "text");
  return stringValue(item.text);
}

export function assertToolSuccess(reply: RpcReply): Record<string, unknown> {
  const result = toolResult(reply);
  assert(result.isError !== true, "MCP tool unexpectedly failed");
  return objectValue(JSON.parse(resultText(result)));
}

export function assertToolError(reply: RpcReply, expected: string): void {
  const result = toolResult(reply);
  assertEquals(result.isError, true, "MCP rejection must set isError");
  // Never include the response or arguments in assertion diagnostics: they can
  // contain opted-in private keys or plaintext.
  assert(
    resultText(result).includes(expected),
    `Expected MCP error containing ${JSON.stringify(expected)}`,
  );
}

class WorkflowClient {
  private readonly server;
  private readonly clientTransport;
  private readonly serverTransport;
  private nextId = 1;
  logNotifications = 0;

  constructor(config: McpConfiguration) {
    this.server = createAegisMcpServer(config);
    [this.clientTransport, this.serverTransport] = InMemoryTransport
      .createLinkedPair();
    this.clientTransport.onmessage = (message) => {
      if ("method" in message && message.method === "notifications/message") {
        this.logNotifications++;
      }
    };
  }

  private async rpc(
    method: string,
    params: Record<string, unknown>,
  ): Promise<RpcReply> {
    const id = this.nextId++;
    const previousHandler = this.clientTransport.onmessage;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await new Promise<RpcReply>((resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error(`Timed out waiting for MCP ${method}`)),
          30_000,
        );
        this.clientTransport.onmessage = (message, extra) => {
          previousHandler?.(message, extra);
          if ("id" in message && message.id === id) {
            resolve(message as unknown as RpcReply);
          }
        };
        void this.clientTransport.send({ jsonrpc: "2.0", id, method, params })
          .catch(() => reject(new Error(`MCP transport failed for ${method}`)));
      });
    } finally {
      clearTimeout(timer);
      this.clientTransport.onmessage = previousHandler;
    }
  }

  async connect(): Promise<void> {
    await this.server.connect(this.serverTransport);
    await this.clientTransport.start();
    const reply = await this.rpc("initialize", {
      protocolVersion: LATEST_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "aegis-workflow-test", version: "1.0.0" },
    });
    assertEquals(reply.jsonrpc, "2.0");
    assert(!("error" in reply), "MCP initialization failed");
    const initialized = objectValue(reply.result);
    assertEquals(initialized.protocolVersion, LATEST_PROTOCOL_VERSION);
    assertEquals(objectValue(initialized.serverInfo).name, "aegis-flash");
    assert("tools" in objectValue(initialized.capabilities), "No MCP tools");
    await this.clientTransport.send({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
  }

  call(name: ToolName, args: Record<string, unknown>): Promise<RpcReply> {
    return this.rpc("tools/call", {
      name: `aegis_flash_${name}`,
      arguments: args,
    });
  }

  async close(): Promise<void> {
    try {
      await this.clientTransport.close();
    } finally {
      try {
        await this.server.close();
      } finally {
        await this.serverTransport.close();
      }
    }
  }
}

export async function withWorkflow(
  options: Partial<McpConfiguration>,
  run: (workflow: Workflow) => Promise<void>,
): Promise<void> {
  const temporary = await Deno.makeTempDir({ prefix: "aegis-mcp-workflow-" });
  const root = `${temporary}/allowed`;
  const outside = `${temporary}/outside`;
  const owned: Uint8Array[] = [];
  const own = (bytes: Uint8Array): Uint8Array => {
    owned.push(bytes);
    return bytes;
  };
  const methods = ["log", "info", "warn", "error", "debug", "trace"] as const;
  const originals = methods.map((method) => console[method]);
  let consoleCalls = 0;
  let client: WorkflowClient | undefined;
  // Count but do not retain or print log arguments, even on test failure.
  for (const method of methods) {
    console[method] = () => {
      consoleCalls++;
    };
  }
  try {
    await Deno.mkdir(root);
    await Deno.mkdir(outside);
    client = new WorkflowClient({
      filesystemMode: "bytes",
      allowedDirectories: [root],
      allowPrivateKeyReturn: false,
      allowPlaintextReturn: false,
      maxByteArrayBytes: 4096,
      maxFileBytes: 64 * 1024,
      host: "127.0.0.1",
      port: 8000,
      allowedHosts: [],
      allowedOrigins: [],
      ...options,
    });
    await client.connect();
    const connected = client;
    await run({
      root,
      outside,
      call: (name, args) => connected.call(name, args),
      own,
      identity: async () => {
        const material = await generateFlashIdentity();
        own(material.kemPrivateKey);
        own(material.signingPrivateKey);
        return material;
      },
    });
  } finally {
    try {
      await client?.close();
    } finally {
      for (const bytes of owned) bytes.fill(0);
      try {
        await Deno.remove(temporary, { recursive: true });
      } finally {
        methods.forEach((method, index) => {
          console[method] = originals[index];
        });
      }
    }
  }
  assertEquals(consoleCalls, 0, "MCP workflow unexpectedly logged to console");
  assertEquals(
    client?.logNotifications,
    0,
    "MCP workflow sent log notifications",
  );
}
