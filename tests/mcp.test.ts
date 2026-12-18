import {
  InMemoryTransport,
  LATEST_PROTOCOL_VERSION,
} from "@modelcontextprotocol/server";
import { createAegisMcpServer } from "../src/mcp/server.ts";
import {
  decodeBase64,
  encodeBase64,
  generateFlashIdentity,
} from "../src/identity.ts";
import {
  assertAllowedDirectory,
  assertAllowedExistingPath,
  assertAllowedOutputPath,
  assertFileSize,
} from "../src/mcp/filesystem.ts";
import type { McpConfiguration } from "../src/mcp/config.ts";
import { assert, assertBytesEqual, assertRejects } from "./helpers.ts";

async function rpc(
  transport: InMemoryTransport,
  id: number,
  method: string,
  params?: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  return await new Promise<Record<string, unknown>>((resolve, reject) => {
    const previousHandler = transport.onmessage;
    const timer = setTimeout(
      () => reject(new Error(`Timed out waiting for ${method}`)),
      5000,
    );
    transport.onmessage = (message, extra) => {
      previousHandler?.(message, extra);
      if ("id" in message && message.id === id) {
        clearTimeout(timer);
        transport.onmessage = previousHandler;
        resolve(message as unknown as Record<string, unknown>);
      }
    };
    void transport.send({ jsonrpc: "2.0", id, method, params }).catch(
      (error) => {
        clearTimeout(timer);
        transport.onmessage = previousHandler;
        reject(error);
      },
    );
  });
}

function configuration(
  mode: McpConfiguration["filesystemMode"],
  directories: string[],
): McpConfiguration {
  return {
    filesystemMode: mode,
    allowedDirectories: directories,
    allowPrivateKeyReturn: false,
    allowPlaintextReturn: false,
    maxByteArrayBytes: 1024,
    maxFileBytes: 1024,
    host: "127.0.0.1",
    port: 8000,
    allowedHosts: [],
    allowedOrigins: [],
  };
}

Deno.test("MCP allowlist accepts paths inside the configured root and rejects traversal", async () => {
  const root = await Deno.makeTempDir({ prefix: "aegis-mcp-allowed-" });
  const outside = await Deno.makeTempDir({ prefix: "aegis-mcp-outside-" });
  try {
    const inputPath = `${root}/input.bin`;
    const outsideInputPath = `${outside}/input.bin`;
    await Deno.writeFile(inputPath, new Uint8Array([1, 2, 3]));
    await Deno.writeFile(outsideInputPath, new Uint8Array([4, 5, 6]));
    const config = configuration("allowlist", [root]);
    assert(
      await assertAllowedExistingPath(config, inputPath) ===
        await Deno.realPath(inputPath),
      "allowed input path did not resolve",
    );
    await assertAllowedOutputPath(config, `${root}/output.bin`);
    await assertRejects(
      () => assertAllowedExistingPath(config, outsideInputPath),
      "outside the configured",
    );
    await assertRejects(
      () => assertAllowedOutputPath(config, `${root}/../escape.bin`),
      "outside the configured",
    );
    assert(
      await assertAllowedDirectory(config, root) === await Deno.realPath(root),
      "allowed key directory did not resolve",
    );
  } finally {
    await Deno.remove(root, { recursive: true });
    await Deno.remove(outside, { recursive: true });
  }
});

Deno.test("MCP bytes mode disallows filesystem operations; unrestricted remains explicit", async () => {
  const root = await Deno.makeTempDir({ prefix: "aegis-mcp-modes-" });
  try {
    const inputPath = `${root}/input.bin`;
    await Deno.writeFile(inputPath, new Uint8Array([1]));
    await assertRejects(
      () => assertAllowedExistingPath(configuration("bytes", []), inputPath),
      "bytes mode",
    );
    const unrestricted = configuration("unrestricted", []);
    assert(
      await assertAllowedExistingPath(unrestricted, inputPath) === inputPath,
      "unrestricted mode unexpectedly rewrote the path",
    );
    await assertFileSize(unrestricted, inputPath);
    await assertRejects(
      () =>
        assertFileSize(
          configuration("unrestricted", []),
          `${root}/missing.bin`,
        ),
    );
  } finally {
    await Deno.remove(root, { recursive: true });
  }
});

Deno.test("MCP path policy enforces regular files and configured file-size limits", async () => {
  const root = await Deno.makeTempDir({ prefix: "aegis-mcp-size-" });
  try {
    const tooLarge = `${root}/large.bin`;
    await Deno.writeFile(tooLarge, new Uint8Array(1025));
    await assertRejects(
      () => assertFileSize(configuration("unrestricted", []), tooLarge),
      "configured MCP limit",
    );
    await assertRejects(
      () => assertFileSize(configuration("unrestricted", []), root),
      "regular file",
    );
    assert(true, "MCP path policy checks completed");
  } finally {
    await Deno.remove(root, { recursive: true });
  }
});

Deno.test("MCP server advertises the crypto tools and verifies a trusted identity", async () => {
  const [clientTransport, serverTransport] = InMemoryTransport
    .createLinkedPair();
  const config = configuration("bytes", []);
  const server = createAegisMcpServer(config);
  const material = await generateFlashIdentity();
  try {
    await server.connect(serverTransport);
    await clientTransport.start();
    const initialized = await rpc(clientTransport, 1, "initialize", {
      protocolVersion: LATEST_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "aegis-test", version: "0.1.0" },
    });
    assert("result" in initialized, "MCP initialize did not return a result");
    await clientTransport.send({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });

    const listed = await rpc(clientTransport, 2, "tools/list", {});
    const listedResult = listed.result as { tools?: Array<{ name: string }> };
    const toolNames = new Set(
      (listedResult.tools ?? []).map((tool) => tool.name),
    );
    for (
      const name of [
        "aegis_flash_generate_identity",
        "aegis_flash_verify_identity",
        "aegis_flash_encrypt",
        "aegis_flash_decrypt",
      ]
    ) {
      assert(toolNames.has(name), `MCP tool missing: ${name}`);
    }

    const privateKeyDenied = await rpc(clientTransport, 7, "tools/call", {
      name: "aegis_flash_generate_identity",
      arguments: { returnPrivateKeys: true },
    });
    assert(
      (privateKeyDenied.result as { isError?: boolean }).isError,
      "MCP generated private-key material for a prohibited return request",
    );

    const verified = await rpc(clientTransport, 3, "tools/call", {
      name: "aegis_flash_verify_identity",
      arguments: {
        identityJson: JSON.stringify(material.publicIdentity),
        trustedFingerprint: material.publicIdentity.fingerprint,
      },
    });
    const callResult = verified.result as {
      content?: Array<{ text?: string }>;
    };
    assert(
      callResult.content?.[0]?.text?.includes('"valid":true'),
      "MCP verify tool did not validate the identity",
    );

    const plaintext = new TextEncoder().encode("MCP encryption round-trip");
    const encrypted = await rpc(clientTransport, 4, "tools/call", {
      name: "aegis_flash_encrypt",
      arguments: {
        mode: "bytes",
        plaintextBase64: encodeBase64(plaintext),
        identityJson: JSON.stringify(material.publicIdentity),
        trustedFingerprint: material.publicIdentity.fingerprint,
        chunkSize: 1024,
      },
    });
    const encryptedResult = encrypted.result as {
      content?: Array<{ text?: string }>;
    };
    const encryptedPayload = JSON.parse(
      encryptedResult.content?.[0]?.text ?? "{}",
    );
    assert(
      typeof encryptedPayload.ciphertextBase64 === "string",
      "MCP encrypt tool returned no ciphertext",
    );

    const denied = await rpc(clientTransport, 5, "tools/call", {
      name: "aegis_flash_decrypt",
      arguments: {
        mode: "bytes",
        ciphertextBase64: encryptedPayload.ciphertextBase64,
        privateKeyBase64: encodeBase64(material.kemPrivateKey),
        expectedFingerprint: material.publicIdentity.fingerprint,
      },
    });
    assert(
      (denied.result as { isError?: boolean }).isError,
      "MCP returned plaintext without policy opt-in",
    );

    config.allowPlaintextReturn = true;
    const decrypted = await rpc(clientTransport, 6, "tools/call", {
      name: "aegis_flash_decrypt",
      arguments: {
        mode: "bytes",
        ciphertextBase64: encryptedPayload.ciphertextBase64,
        privateKeyBase64: encodeBase64(material.kemPrivateKey),
        expectedFingerprint: material.publicIdentity.fingerprint,
      },
    });
    const decryptedResult = decrypted.result as {
      content?: Array<{ text?: string }>;
    };
    const plaintextPayload = JSON.parse(
      decryptedResult.content?.[0]?.text ?? "{}",
    );
    assertBytesEqual(
      decodeBase64(plaintextPayload.plaintextBase64),
      plaintext,
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
    await clientTransport.close();
    await server.close();
  }
});
