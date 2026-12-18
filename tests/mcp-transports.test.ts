import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/server";
import { assert, assertEquals } from "./helpers.ts";

const ROOT = new URL("../", import.meta.url).pathname;
const ENVIRONMENT = [
  "FILESYSTEM_MODE",
  "ALLOWED_DIRS",
  "ALLOW_PRIVATE_KEY_RETURN",
  "ALLOW_PLAINTEXT_RETURN",
  "MAX_BYTES",
  "MAX_FILE_BYTES",
  "HOST",
  "PORT",
  "TOKEN",
  "ALLOWED_HOSTS",
  "ALLOWED_ORIGINS",
].map((name) => `AEGIS_MCP_${name}`);
const initialize = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: LATEST_PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "local-transport-test", version: "1.0.0" },
  },
};

function start(entry: "http" | "stdio", port = 8000) {
  return new Deno.Command(Deno.execPath(), {
    args: [
      "run",
      "--no-prompt",
      "--no-lock",
      `--allow-read=${ROOT}wasm/gen`,
      `--allow-env=${ENVIRONMENT.join(",")}`,
      ...(entry === "http" ? [`--allow-net=127.0.0.1:${port}`] : []),
      `${ROOT}src/mcp/${entry}.ts`,
    ],
    cwd: ROOT,
    env: {
      AEGIS_MCP_FILESYSTEM_MODE: "bytes",
      AEGIS_MCP_ALLOWED_DIRS: "",
      AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN: "false",
      AEGIS_MCP_ALLOW_PLAINTEXT_RETURN: "false",
      AEGIS_MCP_MAX_BYTES: "1024",
      AEGIS_MCP_MAX_FILE_BYTES: "4096",
      AEGIS_MCP_HOST: "127.0.0.1",
      AEGIS_MCP_PORT: String(port),
      AEGIS_MCP_TOKEN: "local-test-token-".repeat(3),
      AEGIS_MCP_ALLOWED_HOSTS: "127.0.0.1",
      AEGIS_MCP_ALLOWED_ORIGINS: "127.0.0.1",
    },
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
}

async function readUntil(
  reader: ReadableStreamDefaultReader<string>,
  expected: string,
): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      (async () => {
        let text = "";
        while (!text.includes(expected)) {
          const next = await reader.read();
          if (next.done) {
            throw new Error("Transport exited before the expected response");
          }
          text += next.value;
        }
        return text;
      })(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error("Local transport response timed out")),
          10_000,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

Deno.test("HTTP entry point rejects untrusted requests and initializes only on loopback", async () => {
  const reservation = Deno.listen({ hostname: "127.0.0.1", port: 0 });
  const port = (reservation.addr as Deno.NetAddr).port;
  reservation.close();
  const child = start("http", port);
  const errors = child.stderr.pipeThrough(new TextDecoderStream()).getReader();
  try {
    await readUntil(errors, "AEGIS Flash MCP listening");
    const request = (headers: Record<string, string>) =>
      fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          ...headers,
        },
        body: JSON.stringify(initialize),
        signal: AbortSignal.timeout(10_000),
      });
    for (
      const [headers, status] of [
        // Deno fetch rewrites Host; raw loopback requests test it separately.
        [{
          origin: "https://evil.invalid",
          authorization: `Bearer ${"local-test-token-".repeat(3)}`,
        }, 403],
        [{}, 401],
        [{ authorization: "Bearer incorrect" }, 401],
      ] as Array<[Record<string, string>, number]>
    ) {
      const response = await request(headers);
      assertEquals(response.status, status);
      await response.text();
    }
    const response = await request({
      authorization: `Bearer ${"local-test-token-".repeat(3)}`,
    });
    assertEquals(response.status, 200);
    const text = await response.text();
    const reply = JSON.parse(
      text.startsWith("data:") || text.includes("\ndata:")
        ? text.split("\n").find((line) => line.startsWith("data:"))!.slice(5)
        : text,
    );
    assertEquals(reply.id, 1);
    assertEquals(reply.result.serverInfo.name, "aegis-flash");
  } finally {
    child.kill("SIGTERM");
    await child.status;
    await errors.cancel();
    errors.releaseLock();
    await child.stdin.close();
    await child.stdout.cancel();
  }
});

Deno.test("stdio entry point initializes and lists tools without network permission", async () => {
  const child = start("stdio");
  const output = child.stdout.pipeThrough(new TextDecoderStream()).getReader();
  const errors = child.stderr.pipeThrough(new TextDecoderStream()).getReader();
  const input = child.stdin.getWriter();
  try {
    await readUntil(errors, "AEGIS Flash MCP server ready over stdio");
    await input.write(
      new TextEncoder().encode(`${JSON.stringify(initialize)}\n`),
    );
    const initialized = JSON.parse((await readUntil(output, "\n")).trim());
    assertEquals(initialized.id, 1);
    assertEquals(initialized.result.serverInfo.name, "aegis-flash");
    await input.write(
      new TextEncoder().encode(
        `${
          JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/initialized",
          })
        }\n${
          JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/list",
            params: {},
          })
        }\n`,
      ),
    );
    const listed = JSON.parse((await readUntil(output, "\n")).trim());
    assertEquals(listed.id, 2);
    assertEquals(listed.result.tools.length, 4);
    assert(
      listed.result.tools.some((tool: { name: string }) =>
        tool.name === "aegis_flash_decrypt"
      ),
      "Decrypt tool missing",
    );
  } finally {
    child.kill("SIGINT");
    await child.status;
    await input.close();
    input.releaseLock();
    await output.cancel();
    output.releaseLock();
    await errors.cancel();
    errors.releaseLock();
  }
});
