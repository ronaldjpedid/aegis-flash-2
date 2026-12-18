import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import {
  decryptBytes,
  encryptBytes,
  MAX_BYTE_ARRAY_SIZE,
} from "../container.ts";
import { decryptFile, encryptFile } from "../files.ts";
import { KEM } from "../vendor/pqclean/wasm/index.ts";
import {
  assertTrustedFlashIdentity,
  decodeBase64,
  encodeBase64,
  generateFlashIdentity,
} from "../identity.ts";
import {
  readPrivateKey,
  readPublicIdentity,
  saveFlashIdentity,
} from "../keyfiles.ts";
import type { McpConfiguration } from "./config.ts";
import {
  assertAllowedDirectory,
  assertAllowedExistingPath,
  assertAllowedOutputPath,
  assertFileSize,
} from "./filesystem.ts";

const MAX_IDENTITY_JSON = 64 * 1024;
const MAX_BASE64_INPUT = Math.ceil(MAX_BYTE_ARRAY_SIZE / 3) * 4;
const MAX_BASE64_CONTAINER =
  Math.ceil((MAX_BYTE_ARRAY_SIZE + 1024 * 1024) / 3) * 4;

function result(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value) }] };
}

function failure(error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  return { content: [{ type: "text" as const, text: message }], isError: true };
}

async function identityValue(
  config: McpConfiguration,
  identityJson: string | undefined,
  identityPath: string | undefined,
): Promise<unknown> {
  if (identityJson && identityPath) {
    throw new TypeError("Provide identityJson or identityPath, not both");
  }
  if (identityPath) {
    const path = await assertAllowedExistingPath(config, identityPath);
    const stat = await Deno.stat(path);
    if (!stat.isFile || stat.size > MAX_IDENTITY_JSON) {
      throw new RangeError(
        "Identity bundle must be a regular file no larger than 64 KiB",
      );
    }
    return await readPublicIdentity(path);
  }
  if (!identityJson) {
    throw new TypeError("A public identity bundle is required");
  }
  return identityJson;
}

function ensureByteMode(config: McpConfiguration): void {
  if (config.filesystemMode !== "bytes") {
    throw new Error(
      "This MCP server is configured for file mode; use file paths for this operation",
    );
  }
}

function ensureFileMode(config: McpConfiguration): void {
  if (config.filesystemMode === "bytes") {
    throw new Error(
      "This MCP server is in bytes mode; configure allowlist or unrestricted file mode to use paths",
    );
  }
}

export function createAegisMcpServer(config: McpConfiguration): McpServer {
  const server = new McpServer({ name: "aegis-flash", version: "2.0.0" });

  server.registerTool(
    "aegis_flash_generate_identity",
    {
      description:
        "Generate a paired ML-KEM-1024 encryption key and ML-DSA-44 signing identity. Private keys are only returned when explicitly enabled by server configuration.",
      inputSchema: z.object({
        outputDirectory: z.string().min(1).max(4096).optional(),
        returnPrivateKeys: z.boolean().optional(),
      }),
    },
    async ({ outputDirectory, returnPrivateKeys }) => {
      if (returnPrivateKeys && !config.allowPrivateKeyReturn) {
        return failure(
          new Error(
            "Private-key return is disabled; set AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN=true to opt in",
          ),
        );
      }
      if (!outputDirectory && !returnPrivateKeys) {
        return failure(
          new Error(
            "Provide outputDirectory or explicitly request private keys when server policy permits it",
          ),
        );
      }
      let material;
      try {
        const directory = outputDirectory
          ? await assertAllowedDirectory(config, outputDirectory)
          : undefined;
        material = await generateFlashIdentity();
        let savedPaths:
          | Awaited<ReturnType<typeof saveFlashIdentity>>
          | undefined;
        if (directory) {
          savedPaths = await saveFlashIdentity(directory, material);
        }
        return result({
          publicIdentity: material.publicIdentity,
          fingerprint: material.publicIdentity.fingerprint,
          files: savedPaths,
          ...(returnPrivateKeys
            ? {
              privateKeysBase64: {
                kem: encodeBase64(material.kemPrivateKey),
                signing: encodeBase64(material.signingPrivateKey),
              },
              warning:
                "Private keys are being returned to the MCP client and may enter agent context or logs.",
            }
            : {}),
        });
      } catch (error) {
        return failure(error);
      } finally {
        material?.kemPrivateKey.fill(0);
        material?.signingPrivateKey.fill(0);
      }
    },
  );

  server.registerTool(
    "aegis_flash_verify_identity",
    {
      description:
        "Verify a flash identity's self-signature and compare its fingerprint with an independently trusted SHA-256 fingerprint.",
      inputSchema: z.object({
        identityJson: z.string().max(MAX_IDENTITY_JSON).optional(),
        identityPath: z.string().min(1).max(4096).optional(),
        trustedFingerprint: z.string().regex(/^[a-fA-F0-9]{64}$/),
      }),
    },
    async ({ identityJson, identityPath, trustedFingerprint }) => {
      try {
        const value = await identityValue(config, identityJson, identityPath);
        const identity = await assertTrustedFlashIdentity(
          value,
          trustedFingerprint,
        );
        return result({ valid: true, fingerprint: identity.fingerprint });
      } catch (error) {
        return failure(error);
      }
    },
  );

  server.registerTool(
    "aegis_flash_encrypt",
    {
      description:
        "Encrypt bytes or a file to a trusted flash identity using the versioned, chunk-authenticated Aegis container.",
      inputSchema: z.object({
        mode: z.enum(["bytes", "file"]).default("bytes"),
        plaintextBase64: z.string().max(MAX_BASE64_INPUT).optional(),
        inputPath: z.string().min(1).max(4096).optional(),
        outputPath: z.string().min(1).max(4096).optional(),
        identityJson: z.string().max(MAX_IDENTITY_JSON).optional(),
        identityPath: z.string().min(1).max(4096).optional(),
        trustedFingerprint: z.string().regex(/^[a-fA-F0-9]{64}$/),
        chunkSize: z.number().int().min(1024).max(4 * 1024 * 1024).optional(),
      }),
    },
    async (
      {
        mode,
        plaintextBase64,
        inputPath,
        outputPath,
        identityJson,
        identityPath,
        trustedFingerprint,
        chunkSize,
      },
    ) => {
      try {
        const recipient = await identityValue(
          config,
          identityJson,
          identityPath,
        );
        await assertTrustedFlashIdentity(recipient, trustedFingerprint);
        if (mode === "bytes") {
          ensureByteMode(config);
          if (plaintextBase64 === undefined || inputPath || outputPath) {
            throw new TypeError(
              "Bytes mode requires plaintextBase64 and does not accept file paths",
            );
          }
          const plaintext = decodeBase64(plaintextBase64, "plaintextBase64");
          if (plaintext.length > config.maxByteArrayBytes) {
            plaintext.fill(0);
            throw new RangeError(
              `Input exceeds configured MCP byte limit of ${config.maxByteArrayBytes}`,
            );
          }
          try {
            const encrypted = await encryptBytes(
              plaintext,
              recipient,
              trustedFingerprint,
              { chunkSize },
            );
            return result({
              formatVersion: 1,
              ciphertextBase64: encodeBase64(encrypted),
            });
          } finally {
            plaintext.fill(0);
          }
        }

        ensureFileMode(config);
        if (plaintextBase64 || !inputPath || !outputPath) {
          throw new TypeError(
            "File mode requires inputPath and outputPath and does not accept plaintextBase64",
          );
        }
        const source = await assertAllowedExistingPath(config, inputPath);
        const destination = outputPath;
        await assertAllowedOutputPath(config, destination);
        await assertFileSize(config, source);
        await encryptFile(source, destination, recipient, trustedFingerprint, {
          chunkSize,
          maxInputBytes: config.maxFileBytes,
        });
        return result({ formatVersion: 1, outputPath: destination });
      } catch (error) {
        return failure(error);
      }
    },
  );

  server.registerTool(
    "aegis_flash_decrypt",
    {
      description:
        "Decrypt an authenticated Aegis container from bytes or a file. Plaintext is returned to the agent only when explicitly permitted by server configuration.",
      inputSchema: z.object({
        mode: z.enum(["bytes", "file"]).default("bytes"),
        ciphertextBase64: z.string().max(MAX_BASE64_CONTAINER).optional(),
        inputPath: z.string().min(1).max(4096).optional(),
        outputPath: z.string().min(1).max(4096).optional(),
        privateKeyBase64: z.string().max(16 * 1024).optional(),
        privateKeyPath: z.string().min(1).max(4096).optional(),
        expectedFingerprint: z.string().regex(/^[a-fA-F0-9]{64}$/).optional(),
      }),
    },
    async (
      {
        mode,
        ciphertextBase64,
        inputPath,
        outputPath,
        privateKeyBase64,
        privateKeyPath,
        expectedFingerprint,
      },
    ) => {
      let privateKey: Uint8Array | undefined;
      let plaintext: Uint8Array | undefined;
      try {
        if (privateKeyBase64 && privateKeyPath) {
          throw new TypeError(
            "Provide privateKeyBase64 or privateKeyPath, not both",
          );
        }
        if (mode === "bytes") {
          ensureByteMode(config);
          if (
            ciphertextBase64 === undefined || inputPath || outputPath ||
            privateKeyPath
          ) {
            throw new TypeError(
              "Bytes mode requires ciphertextBase64 and privateKeyBase64; file paths are not accepted",
            );
          }
          if (!config.allowPlaintextReturn) {
            throw new Error(
              "Plaintext return is disabled; set AEGIS_MCP_ALLOW_PLAINTEXT_RETURN=true to opt in",
            );
          }
          if (!privateKeyBase64) {
            throw new TypeError("privateKeyBase64 is required in bytes mode");
          }
          const kemPrivateKeyLength = new KEM("ml-kem-1024").privateKeySize;
          privateKey = decodeBase64(privateKeyBase64, "privateKeyBase64");
          if (privateKey.length !== kemPrivateKeyLength) {
            throw new TypeError(
              `ML-KEM private key must be ${kemPrivateKeyLength} bytes`,
            );
          }
          const ciphertext = decodeBase64(ciphertextBase64, "ciphertextBase64");
          if (ciphertext.length > config.maxByteArrayBytes + 16 * 1024 * 1024) {
            ciphertext.fill(0);
            throw new RangeError(
              "Ciphertext exceeds configured MCP byte limit",
            );
          }
          try {
            plaintext = await decryptBytes(
              ciphertext,
              privateKey,
              expectedFingerprint,
            );
          } finally {
            ciphertext.fill(0);
          }
          if (plaintext.length > config.maxByteArrayBytes) {
            throw new RangeError(
              `Plaintext exceeds configured MCP byte limit of ${config.maxByteArrayBytes}`,
            );
          }
          return result({ plaintextBase64: encodeBase64(plaintext) });
        }

        ensureFileMode(config);
        if (ciphertextBase64 || !inputPath || !outputPath || !privateKeyPath) {
          throw new TypeError(
            "File mode requires inputPath, outputPath, and privateKeyPath",
          );
        }
        const source = await assertAllowedExistingPath(config, inputPath);
        const keyPath = await assertAllowedExistingPath(config, privateKeyPath);
        await assertAllowedOutputPath(config, outputPath);
        await assertFileSize(config, source);
        privateKey = await readPrivateKey(
          keyPath,
          new KEM("ml-kem-1024").privateKeySize,
        );
        await decryptFile(source, outputPath, privateKey, expectedFingerprint, {
          maxInputBytes: config.maxFileBytes,
        });
        return result({ outputPath });
      } catch (error) {
        return failure(error);
      } finally {
        privateKey?.fill(0);
        plaintext?.fill(0);
      }
    },
  );

  return server;
}
