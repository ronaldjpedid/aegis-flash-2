import { decodeBase64, encodeBase64 } from "../src/identity.ts";
import { encryptBytes } from "../src/container.ts";
import { assertBytesEqual, assertEquals } from "./helpers.ts";
import {
  assertToolError,
  assertToolSuccess,
  withWorkflow,
} from "./mcp-test-helpers.ts";

Deno.test("canonical base64 decodes large valid payloads without exhausting the regex stack", () => {
  const bytes = new Uint8Array(4 * 1024 * 1024).fill(173);
  let restored: Uint8Array | undefined;
  try {
    restored = decodeBase64(encodeBase64(bytes));
    assertBytesEqual(restored, bytes);
  } finally {
    bytes.fill(0);
    restored?.fill(0);
  }
});

Deno.test("MCP plaintext byte limit applies to decrypted output at and above its boundary", async () => {
  await withWorkflow(
    { maxByteArrayBytes: 32, allowPlaintextReturn: true },
    async (workflow) => {
      const identity = await workflow.identity();
      for (const length of [32, 33]) {
        const plaintext = workflow.own(new Uint8Array(length).fill(43));
        const ciphertext = await encryptBytes(
          plaintext,
          identity.publicIdentity,
          identity.publicIdentity.fingerprint,
        );
        const reply = await workflow.call("decrypt", {
          ciphertextBase64: encodeBase64(ciphertext),
          privateKeyBase64: encodeBase64(identity.kemPrivateKey),
          expectedFingerprint: identity.publicIdentity.fingerprint,
        });
        if (length > 32) assertToolError(reply, "configured MCP byte limit");
        else {
          const result = assertToolSuccess(reply);
          const restored = workflow.own(
            decodeBase64(String(result.plaintextBase64)),
          );
          assertEquals(restored.length, length);
          assertBytesEqual(restored, plaintext);
        }
      }
    },
  );
});
