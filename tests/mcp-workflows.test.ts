import { decodeBase64, encodeBase64 } from "../src/identity.ts";
import { SIG } from "../src/vendor/pqclean/wasm/index.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
} from "./helpers.ts";
import {
  assertToolError,
  assertToolSuccess,
  objectValue,
  type RpcReply,
  stringValue,
  type ToolName,
  withWorkflow,
  type Workflow,
} from "./mcp-test-helpers.ts";

const encoder = new TextEncoder();

async function rejectedCalls(
  workflow: Workflow,
  name: ToolName,
  cases: Array<{ args: Record<string, unknown>; message: string }>,
): Promise<void> {
  for (const { args, message } of cases) {
    assertToolError(await workflow.call(name, args), message);
  }
}

async function directoryEntries(root: string): Promise<string> {
  const names = [];
  for await (const entry of Deno.readDir(root)) names.push(entry.name);
  return names.sort().join("\n");
}

async function assertAbsent(path: string): Promise<void> {
  const error = await assertRejects(() => Deno.stat(path));
  assert(error instanceof Deno.errors.NotFound, "Output must not exist");
}

async function assertMode(path: string, mode: number): Promise<void> {
  if (Deno.build.os !== "windows") {
    const stat = await Deno.stat(path);
    assert(stat.mode !== null, "POSIX file mode is missing");
    assertEquals(stat.mode & 0o777, mode, "Unexpected POSIX permissions");
  }
}

function assertNoPlaintext(reply: RpcReply, plaintext: Uint8Array): void {
  const serialized = JSON.stringify(reply);
  assert(
    !serialized.includes(encodeBase64(plaintext)) &&
      !serialized.includes(new TextDecoder().decode(plaintext).trim()),
    "File-mode MCP result exposed plaintext",
  );
}

async function savedIdentity(workflow: Workflow) {
  const generated = assertToolSuccess(
    await workflow.call("generate_identity", {
      outputDirectory: workflow.root,
    }),
  );
  const publicIdentity = objectValue(generated.publicIdentity);
  const fingerprint = stringValue(generated.fingerprint);
  assertEquals(publicIdentity.fingerprint, fingerprint);
  assertEquals(generated.privateKeysBase64, undefined);
  const files = objectValue(generated.files);
  assertEquals(
    files.publicIdentityPath,
    `${workflow.root}/identity.public.json`,
  );
  assertEquals(
    files.kemPrivateKeyPath,
    `${workflow.root}/identity.kem.private`,
  );
  assertEquals(
    files.signingPrivateKeyPath,
    `${workflow.root}/identity.sign.private`,
  );
  return {
    publicIdentity,
    fingerprint,
    identityJson: JSON.stringify(publicIdentity),
    identityPath: stringValue(files.publicIdentityPath),
    privateKeyPath: stringValue(files.kemPrivateKeyPath),
    signingPrivateKeyPath: stringValue(files.signingPrivateKeyPath),
  };
}

async function encryptedFile(workflow: Workflow) {
  const identity = await savedIdentity(workflow);
  const plaintext = workflow.own(encoder.encode(
    "MCP confidential file contents must never enter agent results.\n".repeat(
      50,
    ),
  ));
  const inputPath = `${workflow.root}/input.txt`;
  const ciphertextPath = `${workflow.root}/encrypted.aegis`;
  await Deno.writeFile(inputPath, plaintext);
  const reply = await workflow.call("encrypt", {
    mode: "file",
    inputPath,
    outputPath: ciphertextPath,
    identityPath: identity.identityPath,
    trustedFingerprint: identity.fingerprint,
    chunkSize: 1024,
  });
  const result = assertToolSuccess(reply);
  assertEquals(result.formatVersion, 1);
  assertEquals(result.outputPath, ciphertextPath);
  assertEquals(
    Object.keys(result).sort().join(","),
    "formatVersion,outputPath",
  );
  assertNoPlaintext(reply, plaintext);
  return { ...identity, plaintext, inputPath, ciphertextPath };
}

Deno.test("MCP generation saves a verified identity owner-only and preserves existing keys", async () => {
  await withWorkflow({ filesystemMode: "allowlist" }, async (workflow) => {
    const saved = await savedIdentity(workflow);
    assertEquals(
      await directoryEntries(workflow.root),
      "identity.kem.private\nidentity.public.json\nidentity.sign.private",
    );
    const kem = workflow.own(await Deno.readFile(saved.privateKeyPath));
    const signing = workflow.own(
      await Deno.readFile(saved.signingPrivateKeyPath),
    );
    assertEquals(kem.length, 3168);
    assertEquals(signing.length, 2560);
    assertEquals(
      JSON.parse(await Deno.readTextFile(saved.identityPath)).fingerprint,
      saved.fingerprint,
    );
    await assertMode(workflow.root, 0o700);
    await assertMode(saved.privateKeyPath, 0o600);
    await assertMode(saved.signingPrivateKeyPath, 0o600);
    await assertMode(saved.identityPath, 0o644);
    const verified = assertToolSuccess(
      await workflow.call("verify_identity", {
        identityPath: saved.identityPath,
        trustedFingerprint: saved.fingerprint.toUpperCase(),
      }),
    );
    assertEquals(verified.valid, true);
    assertEquals(verified.fingerprint, saved.fingerprint);
    const originalPublic = await Deno.readTextFile(saved.identityPath);
    assertToolError(
      await workflow.call("generate_identity", {
        outputDirectory: workflow.root,
      }),
      "Refusing to overwrite existing key file",
    );
    assertBytesEqual(
      workflow.own(await Deno.readFile(saved.privateKeyPath)),
      kem,
    );
    assertBytesEqual(
      workflow.own(await Deno.readFile(saved.signingPrivateKeyPath)),
      signing,
    );
    assertEquals(await Deno.readTextFile(saved.identityPath), originalPublic);
    assertEquals(
      await directoryEntries(workflow.root),
      "identity.kem.private\nidentity.public.json\nidentity.sign.private",
    );
  });
});

Deno.test("MCP generation requires a destination or policy-approved private-key opt-in", async () => {
  await withWorkflow({}, async (workflow) => {
    await rejectedCalls(workflow, "generate_identity", [
      { args: {}, message: "Provide outputDirectory" },
      {
        args: { returnPrivateKeys: false },
        message: "Provide outputDirectory",
      },
      {
        args: { returnPrivateKeys: true },
        message: "Private-key return is disabled",
      },
      {
        args: { outputDirectory: workflow.root, returnPrivateKeys: true },
        message: "Private-key return is disabled",
      },
      { args: { outputDirectory: workflow.root }, message: "bytes mode" },
    ]);
    assertEquals(await directoryEntries(workflow.root), "");
  });
  await withWorkflow({ allowPrivateKeyReturn: true }, async (workflow) => {
    assertToolError(
      await workflow.call("generate_identity", {}),
      "Provide outputDirectory",
    );
  });
});

Deno.test("MCP opted-in private keys have correct sizes and support signed and byte round-trips without logs", async () => {
  await withWorkflow({
    allowPrivateKeyReturn: true,
    allowPlaintextReturn: true,
  }, async (workflow) => {
    const generated = assertToolSuccess(
      await workflow.call("generate_identity", {
        returnPrivateKeys: true,
      }),
    );
    const identity = objectValue(generated.publicIdentity);
    const fingerprint = stringValue(generated.fingerprint);
    assertEquals(identity.fingerprint, fingerprint);
    assertEquals(identity.kemAlgorithm, "ml-kem-1024");
    assertEquals(identity.signatureAlgorithm, "ml-dsa-44");
    assertEquals(decodeBase64(stringValue(identity.kemPublicKey)).length, 1568);
    assertEquals(
      decodeBase64(stringValue(identity.signingPublicKey)).length,
      1312,
    );
    assertEquals(decodeBase64(stringValue(identity.signature)).length, 2420);
    assertEquals(generated.files, undefined);
    assert(
      stringValue(generated.warning).includes(
        "may enter agent context or logs",
      ),
      "Missing private-key warning",
    );
    const privateKeys = objectValue(generated.privateKeysBase64);
    const kem = workflow.own(decodeBase64(stringValue(privateKeys.kem)));
    const signing = workflow.own(
      decodeBase64(stringValue(privateKeys.signing)),
    );
    const kemSnapshot = workflow.own(kem.slice());
    const signingSnapshot = workflow.own(signing.slice());
    assertEquals(kem.length, 3168);
    assertEquals(signing.length, 2560);
    const sig = new SIG("ml-dsa-44");
    const challenge = encoder.encode("MCP returned signing key challenge");
    const signature = sig.sign(challenge, signing);
    assert(
      sig.verify(
        challenge,
        signature,
        decodeBase64(stringValue(identity.signingPublicKey)),
      ),
      "Returned signing key does not match the public identity",
    );
    const verified = assertToolSuccess(
      await workflow.call("verify_identity", {
        identityJson: JSON.stringify(identity),
        trustedFingerprint: fingerprint,
      }),
    );
    assertEquals(verified.valid, true);
    assertEquals(verified.fingerprint, fingerprint);
    for (
      const plaintext of [
        new Uint8Array(),
        Uint8Array.of(0, 255, 128, 13, 10),
        Uint8Array.from({ length: 2085 }, (_, i) => i % 251),
      ]
    ) {
      const encrypted = assertToolSuccess(
        await workflow.call("encrypt", {
          plaintextBase64: encodeBase64(plaintext),
          identityJson: JSON.stringify(identity),
          trustedFingerprint: fingerprint,
          chunkSize: 1024,
        }),
      );
      assertEquals(encrypted.formatVersion, 1);
      const ciphertextBase64 = stringValue(encrypted.ciphertextBase64);
      assert(
        decodeBase64(ciphertextBase64).length > plaintext.length,
        "No container overhead",
      );
      const decrypted = assertToolSuccess(
        await workflow.call("decrypt", {
          ciphertextBase64,
          privateKeyBase64: encodeBase64(kem),
          expectedFingerprint: fingerprint.toUpperCase(),
        }),
      );
      assertBytesEqual(
        workflow.own(decodeBase64(stringValue(decrypted.plaintextBase64))),
        plaintext,
      );
    }
    assertBytesEqual(kem, kemSnapshot, "Caller-owned KEM key was modified");
    assertBytesEqual(
      signing,
      signingSnapshot,
      "Caller-owned signing key was modified",
    );
    assertEquals(await directoryEntries(workflow.root), "");
  });
});

Deno.test("MCP identityPath rejects ambiguous, missing, malformed, oversized and non-file bundles", async () => {
  await withWorkflow({ filesystemMode: "allowlist" }, async (workflow) => {
    const saved = await savedIdentity(workflow);
    const malformed = `${workflow.root}/malformed.json`;
    const oversized = `${workflow.root}/oversized.json`;
    const missingFields = `${workflow.root}/missing-fields.json`;
    await Deno.writeTextFile(malformed, "{");
    await Deno.writeFile(oversized, new Uint8Array(64 * 1024 + 1));
    await Deno.writeTextFile(missingFields, "{}");
    const trustedFingerprint = saved.fingerprint;
    await rejectedCalls(workflow, "verify_identity", [
      {
        args: { trustedFingerprint },
        message: "public identity bundle is required",
      },
      {
        args: { identityJson: "", trustedFingerprint },
        message: "public identity bundle is required",
      },
      {
        args: {
          identityJson: saved.identityJson,
          identityPath: saved.identityPath,
          trustedFingerprint,
        },
        message: "not both",
      },
      {
        args: {
          identityPath: `${workflow.root}/missing.json`,
          trustedFingerprint,
        },
        message: "No such file",
      },
      {
        args: { identityPath: malformed, trustedFingerprint },
        message: "Public identity file is not valid JSON",
      },
      {
        args: { identityPath: oversized, trustedFingerprint },
        message: "no larger than 64 KiB",
      },
      {
        args: { identityPath: workflow.root, trustedFingerprint },
        message: "regular file",
      },
      {
        args: { identityPath: missingFields, trustedFingerprint },
        message: "missing or unexpected fields",
      },
    ]);
    assertToolError(
      await workflow.call("encrypt", {
        identityJson: saved.identityJson,
        identityPath: saved.identityPath,
        trustedFingerprint,
        mode: "file",
        inputPath: malformed,
        outputPath: `${workflow.root}/must-not-exist.aegis`,
      }),
      "not both",
    );
    await assertAbsent(`${workflow.root}/must-not-exist.aegis`);
  });
});

Deno.test("MCP identity verification and encryption reject malformed keys, signatures and untrusted fingerprints", async () => {
  await withWorkflow({}, async (workflow) => {
    const material = await workflow.identity();
    const identity = material.publicIdentity;
    const trustedFingerprint = identity.fingerprint;
    const signature = decodeBase64(identity.signature);
    signature[0] ^= 1;
    const { signature: _signature, ...missingSignature } = identity;
    const candidates: Array<{ identityJson: string; message: string }> = [
      { identityJson: "{", message: "not valid JSON" },
      { identityJson: "[]", message: "JSON object" },
      {
        identityJson: JSON.stringify(missingSignature),
        message: "missing or unexpected fields",
      },
      {
        identityJson: JSON.stringify({ ...identity, extra: true }),
        message: "missing or unexpected fields",
      },
      {
        identityJson: JSON.stringify({ ...identity, version: 2 }),
        message: "Unsupported or malformed",
      },
      {
        identityJson: JSON.stringify({ ...identity, kemPublicKey: "%%%=" }),
        message: "ML-KEM public key is not valid canonical base64",
      },
      {
        identityJson: JSON.stringify({ ...identity, kemPublicKey: "AB==" }),
        message: "not canonical base64",
      },
      {
        identityJson: JSON.stringify({ ...identity, kemPublicKey: "AA==" }),
        message: "ML-KEM public key must be 1568 bytes",
      },
      {
        identityJson: JSON.stringify({ ...identity, signingPublicKey: "AA==" }),
        message: "ML-DSA public key must be 1312 bytes",
      },
      {
        identityJson: JSON.stringify({ ...identity, signature: "" }),
        message: "signature has an invalid length",
      },
      {
        identityJson: JSON.stringify({
          ...identity,
          signature: encodeBase64(signature),
        }),
        message: "signature is invalid",
      },
      {
        identityJson: JSON.stringify({
          ...identity,
          fingerprint: "0".repeat(64),
        }),
        message: "fingerprint does not match its public keys",
      },
    ];
    for (const { identityJson, message } of candidates) {
      assertToolError(
        await workflow.call("verify_identity", {
          identityJson,
          trustedFingerprint,
        }),
        message,
      );
    }
    const identityJson = JSON.stringify(identity);
    for (const name of ["verify_identity", "encrypt"] as const) {
      assertToolError(
        await workflow.call(name, {
          identityJson,
          trustedFingerprint: "0".repeat(64),
          plaintextBase64: "AA==",
        }),
        "does not match the trusted fingerprint",
      );
    }
  });
});

Deno.test("MCP file-mode workflow encrypts and decrypts allowed paths without returning plaintext", async () => {
  await withWorkflow({ filesystemMode: "allowlist" }, async (workflow) => {
    const fixture = await encryptedFile(workflow);
    const outputPath = `${workflow.root}/decrypted.txt`;
    const reply = await workflow.call("decrypt", {
      mode: "file",
      inputPath: fixture.ciphertextPath,
      outputPath,
      privateKeyPath: fixture.privateKeyPath,
      expectedFingerprint: fixture.fingerprint,
    });
    const decrypted = assertToolSuccess(reply);
    assertEquals(decrypted.outputPath, outputPath);
    assertEquals(Object.keys(decrypted).join(","), "outputPath");
    assertNoPlaintext(reply, fixture.plaintext);
    assertBytesEqual(
      workflow.own(await Deno.readFile(outputPath)),
      fixture.plaintext,
    );
    await assertMode(fixture.ciphertextPath, 0o600);
    await assertMode(outputPath, 0o600);
    assertEquals(
      await directoryEntries(workflow.root),
      "decrypted.txt\nencrypted.aegis\nidentity.kem.private\nidentity.public.json\nidentity.sign.private\ninput.txt",
    );
  });
});

Deno.test("MCP failed file authentication removes partial outputs and preserves existing destinations", async () => {
  await withWorkflow({ filesystemMode: "allowlist" }, async (workflow) => {
    const fixture = await encryptedFile(workflow);
    const other = await workflow.identity();
    const wrongKeyPath = `${workflow.root}/wrong.private`;
    await Deno.writeFile(wrongKeyPath, other.kemPrivateKey, { mode: 0o600 });
    const ciphertext = await Deno.readFile(fixture.ciphertextPath);
    const modified = ciphertext.slice();
    // Corrupt the final tag, after multiple data frames have been decrypted to
    // the temporary file, rather than failing before any plaintext is written.
    modified[modified.length - 1] ^= 1;
    const trailing = new Uint8Array(ciphertext.length + 1);
    trailing.set(ciphertext);
    const variants = [
      { name: "modified", bytes: modified, message: "authentication failed" },
      {
        name: "truncated",
        bytes: ciphertext.slice(0, -1),
        message: "Truncated",
      },
      { name: "trailing", bytes: trailing, message: "Trailing bytes" },
    ];
    for (const variant of variants) {
      await Deno.writeFile(
        `${workflow.root}/${variant.name}.aegis`,
        variant.bytes,
      );
    }
    const before = await directoryEntries(workflow.root);
    const failures = [
      {
        name: "wrong-key",
        inputPath: fixture.ciphertextPath,
        privateKeyPath: wrongKeyPath,
        expectedFingerprint: fixture.fingerprint,
        message: "authentication failed",
      },
      {
        name: "wrong-fingerprint",
        inputPath: fixture.ciphertextPath,
        privateKeyPath: fixture.privateKeyPath,
        expectedFingerprint: other.publicIdentity.fingerprint,
        message: "different flash identity",
      },
      ...variants.map((variant) => ({
        name: variant.name,
        inputPath: `${workflow.root}/${variant.name}.aegis`,
        privateKeyPath: fixture.privateKeyPath,
        expectedFingerprint: fixture.fingerprint,
        message: variant.message,
      })),
    ];
    for (const failure of failures) {
      const outputPath = `${workflow.root}/${failure.name}.txt`;
      const reply = await workflow.call("decrypt", {
        mode: "file",
        inputPath: failure.inputPath,
        outputPath,
        privateKeyPath: failure.privateKeyPath,
        expectedFingerprint: failure.expectedFingerprint,
      });
      assertToolError(reply, failure.message);
      assertNoPlaintext(reply, fixture.plaintext);
      await assertAbsent(outputPath);
      assertEquals(
        await directoryEntries(workflow.root),
        before,
        "Failed operation left temporary files",
      );
    }
    const preservedPath = `${workflow.root}/preserved.txt`;
    const preserved = workflow.own(
      encoder.encode("existing destination must remain intact"),
    );
    await Deno.writeFile(preservedPath, preserved, { mode: 0o640 });
    assertToolError(
      await workflow.call("encrypt", {
        mode: "file",
        inputPath: fixture.inputPath,
        outputPath: preservedPath,
        identityJson: fixture.identityJson,
        trustedFingerprint: fixture.fingerprint,
      }),
      "Output already exists",
    );
    assertToolError(
      await workflow.call("decrypt", {
        mode: "file",
        inputPath: `${workflow.root}/modified.aegis`,
        outputPath: preservedPath,
        privateKeyPath: fixture.privateKeyPath,
      }),
      "Output already exists",
    );
    assertBytesEqual(
      workflow.own(await Deno.readFile(preservedPath)),
      preserved,
    );
    await assertMode(preservedPath, 0o640);
    assertEquals(
      await directoryEntries(workflow.root),
      [before, "preserved.txt"].join("\n").split("\n").sort().join("\n"),
    );
    const recoveredPath = `${workflow.root}/recovered.txt`;
    assertEquals(
      assertToolSuccess(
        await workflow.call("decrypt", {
          mode: "file",
          inputPath: fixture.ciphertextPath,
          outputPath: recoveredPath,
          privateKeyPath: fixture.privateKeyPath,
        }),
      ).outputPath,
      recoveredPath,
    );
    assertBytesEqual(
      workflow.own(await Deno.readFile(recoveredPath)),
      fixture.plaintext,
    );
  });
});

Deno.test("MCP allowlist rejects generation, identity, input, output and key path escapes", async () => {
  await withWorkflow({ filesystemMode: "allowlist" }, async (workflow) => {
    const fixture = await encryptedFile(workflow);
    const outsideInput = `${workflow.outside}/input.txt`;
    const outsideIdentity = `${workflow.outside}/identity.json`;
    const outsideKey = `${workflow.outside}/key.private`;
    const outsideOutput = `${workflow.outside}/preserved.txt`;
    await Deno.writeFile(outsideInput, fixture.plaintext);
    await Deno.writeTextFile(outsideIdentity, fixture.identityJson);
    await Deno.copyFile(fixture.privateKeyPath, outsideKey);
    await Deno.writeTextFile(outsideOutput, "outside sentinel");
    const linkedInput = `${workflow.root}/linked-input.txt`;
    const linkedOutput = `${workflow.root}/linked-output.txt`;
    await Deno.symlink(outsideInput, linkedInput);
    await Deno.symlink(outsideOutput, linkedOutput);
    await rejectedCalls(workflow, "generate_identity", [
      {
        args: { outputDirectory: workflow.outside },
        message: "outside the configured MCP allowlist",
      },
      {
        args: { outputDirectory: fixture.inputPath },
        message: "existing directory",
      },
      {
        args: { outputDirectory: `${workflow.root}/missing` },
        message: "No such file",
      },
    ]);
    assertToolError(
      await workflow.call("verify_identity", {
        identityPath: outsideIdentity,
        trustedFingerprint: fixture.fingerprint,
      }),
      "outside the configured MCP allowlist",
    );
    const encrypt = {
      mode: "file",
      inputPath: fixture.inputPath,
      outputPath: `${workflow.root}/denied.aegis`,
      identityJson: fixture.identityJson,
      trustedFingerprint: fixture.fingerprint,
    };
    await rejectedCalls(workflow, "encrypt", [
      {
        args: { ...encrypt, inputPath: outsideInput },
        message: "outside the configured MCP allowlist",
      },
      {
        args: { ...encrypt, inputPath: linkedInput },
        message: "outside the configured MCP allowlist",
      },
      {
        args: {
          ...encrypt,
          outputPath: `${workflow.root}/../outside/new.aegis`,
        },
        message: "outside the configured MCP allowlist",
      },
      {
        args: { ...encrypt, outputPath: linkedOutput },
        message: "resolves outside the configured MCP allowlist",
      },
      {
        args: { ...encrypt, outputPath: `${workflow.root}/` },
        message: "must name a file",
      },
    ]);
    assertToolError(
      await workflow.call("decrypt", {
        mode: "file",
        inputPath: fixture.ciphertextPath,
        outputPath: `${workflow.root}/denied.txt`,
        privateKeyPath: outsideKey,
      }),
      "outside the configured MCP allowlist",
    );
    await assertAbsent(`${workflow.root}/denied.aegis`);
    await assertAbsent(`${workflow.root}/denied.txt`);
    await assertAbsent(`${workflow.outside}/new.aegis`);
    assertEquals(await Deno.readTextFile(outsideOutput), "outside sentinel");
    assertEquals((await Deno.lstat(linkedOutput)).isSymlink, true);
    assertEquals(
      await directoryEntries(workflow.outside),
      "identity.json\ninput.txt\nkey.private\npreserved.txt",
    );
  });
});

Deno.test("MCP server modes reject opposite-mode operations and bytes-mode identity paths", async () => {
  for (const filesystemMode of ["bytes", "allowlist"] as const) {
    await withWorkflow(
      { filesystemMode, allowPlaintextReturn: true },
      async (workflow) => {
        const material = await workflow.identity();
        const identityJson = JSON.stringify(material.publicIdentity);
        const mode = filesystemMode === "bytes" ? "file" : undefined;
        const message = filesystemMode === "bytes"
          ? "server is in bytes mode"
          : "configured for file mode";
        assertToolError(
          await workflow.call("encrypt", {
            mode,
            identityJson,
            trustedFingerprint: material.publicIdentity.fingerprint,
            plaintextBase64: "AA==",
            inputPath: `${workflow.root}/in`,
            outputPath: `${workflow.root}/out`,
          }),
          message,
        );
        assertToolError(
          await workflow.call("decrypt", {
            mode,
            ciphertextBase64: "AA==",
            privateKeyBase64: encodeBase64(material.kemPrivateKey),
            inputPath: `${workflow.root}/in`,
            outputPath: `${workflow.root}/out`,
          }),
          message,
        );
        if (filesystemMode === "bytes") {
          const identityPath = `${workflow.root}/identity.json`;
          await Deno.writeTextFile(identityPath, identityJson);
          assertToolError(
            await workflow.call("verify_identity", {
              identityPath,
              trustedFingerprint: material.publicIdentity.fingerprint,
            }),
            "bytes mode",
          );
        }
      },
    );
  }
});

Deno.test("MCP bytes mode rejects missing fields, file paths, ambiguous keys and malformed base64", async () => {
  await withWorkflow({ allowPlaintextReturn: true }, async (workflow) => {
    const material = await workflow.identity();
    const encrypt = {
      identityJson: JSON.stringify(material.publicIdentity),
      trustedFingerprint: material.publicIdentity.fingerprint,
      plaintextBase64: "AA==",
    };
    await rejectedCalls(workflow, "encrypt", [
      {
        args: { ...encrypt, plaintextBase64: undefined },
        message: "requires plaintextBase64",
      },
      {
        args: { ...encrypt, inputPath: `${workflow.root}/in` },
        message: "does not accept file paths",
      },
      {
        args: { ...encrypt, outputPath: `${workflow.root}/out` },
        message: "does not accept file paths",
      },
      {
        args: { ...encrypt, plaintextBase64: "%%%=" },
        message: "plaintextBase64 is not valid canonical base64",
      },
      {
        args: { ...encrypt, plaintextBase64: "AA" },
        message: "plaintextBase64 is not valid canonical base64",
      },
      {
        args: { ...encrypt, plaintextBase64: "AB==" },
        message: "plaintextBase64 is not canonical base64",
      },
    ]);
    const decrypt = {
      ciphertextBase64: "AA==",
      privateKeyBase64: encodeBase64(material.kemPrivateKey),
    };
    await rejectedCalls(workflow, "decrypt", [
      {
        args: { ...decrypt, privateKeyPath: `${workflow.root}/key` },
        message: "not both",
      },
      {
        args: {
          ciphertextBase64: "AA==",
          privateKeyPath: `${workflow.root}/key`,
        },
        message: "file paths are not accepted",
      },
      {
        args: { ...decrypt, ciphertextBase64: undefined },
        message: "requires ciphertextBase64",
      },
      {
        args: { ...decrypt, inputPath: `${workflow.root}/in` },
        message: "file paths are not accepted",
      },
      {
        args: { ...decrypt, outputPath: `${workflow.root}/out` },
        message: "file paths are not accepted",
      },
      {
        args: { ciphertextBase64: "AA==" },
        message: "privateKeyBase64 is required",
      },
      {
        args: { ...decrypt, privateKeyBase64: "" },
        message: "privateKeyBase64 is required",
      },
      {
        args: { ...decrypt, privateKeyBase64: "%%%=" },
        message: "privateKeyBase64 is not valid canonical base64",
      },
      {
        args: { ...decrypt, privateKeyBase64: "AB==" },
        message: "privateKeyBase64 is not canonical base64",
      },
      {
        args: { ...decrypt, privateKeyBase64: "AA==" },
        message: "ML-KEM private key must be 3168 bytes",
      },
      {
        args: {
          ...decrypt,
          privateKeyBase64: encodeBase64(workflow.own(new Uint8Array(3169))),
        },
        message: "ML-KEM private key must be 3168 bytes",
      },
      {
        args: { ...decrypt, ciphertextBase64: "%%%=" },
        message: "ciphertextBase64 is not valid canonical base64",
      },
      {
        args: { ...decrypt, ciphertextBase64: "AB==" },
        message: "ciphertextBase64 is not canonical base64",
      },
    ]);
    assertEquals(await directoryEntries(workflow.root), "");
  });
});

Deno.test("MCP byte decryption enforces plaintext opt-in and reports authentication failures", async () => {
  await withWorkflow({}, async (workflow) => {
    const material = await workflow.identity();
    assertToolError(
      await workflow.call("decrypt", {
        ciphertextBase64: "AA==",
        privateKeyBase64: encodeBase64(material.kemPrivateKey),
      }),
      "Plaintext return is disabled",
    );
  });
  await withWorkflow({ allowPlaintextReturn: true }, async (workflow) => {
    const recipient = await workflow.identity();
    const other = await workflow.identity();
    const plaintext = workflow.own(encoder.encode("private MCP byte message"));
    const encrypted = assertToolSuccess(
      await workflow.call("encrypt", {
        plaintextBase64: encodeBase64(plaintext),
        identityJson: JSON.stringify(recipient.publicIdentity),
        trustedFingerprint: recipient.publicIdentity.fingerprint,
      }),
    );
    const ciphertextBase64 = stringValue(encrypted.ciphertextBase64);
    const ciphertext = decodeBase64(ciphertextBase64);
    const tampered = ciphertext.slice();
    tampered[tampered.length - 1] ^= 1;
    const decrypt = {
      ciphertextBase64,
      privateKeyBase64: encodeBase64(recipient.kemPrivateKey),
      expectedFingerprint: recipient.publicIdentity.fingerprint,
    };
    await rejectedCalls(workflow, "decrypt", [
      {
        args: {
          ...decrypt,
          privateKeyBase64: encodeBase64(other.kemPrivateKey),
        },
        message: "authentication failed",
      },
      {
        args: {
          ...decrypt,
          expectedFingerprint: other.publicIdentity.fingerprint,
        },
        message: "different flash identity",
      },
      {
        args: { ...decrypt, ciphertextBase64: encodeBase64(tampered) },
        message: "authentication failed",
      },
      {
        args: {
          ...decrypt,
          ciphertextBase64: encodeBase64(ciphertext.slice(0, -1)),
        },
        message: "Truncated",
      },
    ]);
    const recovered = assertToolSuccess(
      await workflow.call("decrypt", decrypt),
    );
    assertBytesEqual(
      workflow.own(decodeBase64(stringValue(recovered.plaintextBase64))),
      plaintext,
    );
  });
});

Deno.test("MCP enforces configured byte-input limits and ciphertext bounds", async () => {
  await withWorkflow(
    { maxByteArrayBytes: 32, allowPlaintextReturn: true },
    async (workflow) => {
      const material = await workflow.identity();
      const encrypt = {
        identityJson: JSON.stringify(material.publicIdentity),
        trustedFingerprint: material.publicIdentity.fingerprint,
      };
      const boundary = workflow.own(new Uint8Array(32).fill(0x5a));
      const encrypted = assertToolSuccess(
        await workflow.call("encrypt", {
          ...encrypt,
          plaintextBase64: encodeBase64(boundary),
        }),
      );
      const recovered = assertToolSuccess(
        await workflow.call("decrypt", {
          ciphertextBase64: encrypted.ciphertextBase64,
          privateKeyBase64: encodeBase64(material.kemPrivateKey),
        }),
      );
      assertBytesEqual(
        workflow.own(decodeBase64(stringValue(recovered.plaintextBase64))),
        boundary,
      );
      assertToolError(
        await workflow.call("encrypt", {
          ...encrypt,
          plaintextBase64: encodeBase64(workflow.own(new Uint8Array(33))),
        }),
        "Input exceeds configured MCP byte limit of 32",
      );
      // Exercise the public schema bound without relying on the decoder's
      // large-input regex, which currently overflows V8's stack before its
      // decoded-byte limit check (reported separately for production review).
      const tooLarge = "A".repeat(Math.ceil((17 * 1024 * 1024) / 3) * 4 + 4);
      const rejected = await workflow.call("decrypt", {
        ciphertextBase64: tooLarge,
        privateKeyBase64: encodeBase64(material.kemPrivateKey),
      });
      assertToolError(rejected, "Input validation error");
      assertToolError(rejected, "ciphertextBase64");
    },
  );
});

Deno.test("MCP file mode rejects mixed or missing fields, bad key files and oversized/nonregular inputs", async () => {
  await withWorkflow(
    { filesystemMode: "allowlist", maxFileBytes: 4096 },
    async (workflow) => {
      const saved = await savedIdentity(workflow);
      const inputPath = `${workflow.root}/input.txt`;
      const outputPath = `${workflow.root}/output.aegis`;
      const shortKey = `${workflow.root}/short.private`;
      const oversized = `${workflow.root}/large.bin`;
      await Deno.writeTextFile(inputPath, "small input");
      await Deno.writeFile(shortKey, workflow.own(new Uint8Array(31)));
      await Deno.writeFile(oversized, new Uint8Array(4097));
      const encrypt = {
        mode: "file",
        inputPath,
        outputPath,
        identityJson: saved.identityJson,
        trustedFingerprint: saved.fingerprint,
      };
      await rejectedCalls(workflow, "encrypt", [
        {
          args: { ...encrypt, inputPath: undefined },
          message: "requires inputPath and outputPath",
        },
        {
          args: { ...encrypt, outputPath: undefined },
          message: "requires inputPath and outputPath",
        },
        {
          args: { ...encrypt, plaintextBase64: "AA==" },
          message: "does not accept plaintextBase64",
        },
        {
          args: { ...encrypt, inputPath: workflow.root },
          message: "regular file",
        },
        {
          args: { ...encrypt, inputPath: oversized },
          message: "File exceeds configured MCP limit of 4096 bytes",
        },
        {
          args: { ...encrypt, outputPath: inputPath },
          message: "must be different",
        },
      ]);
      const decrypt = {
        mode: "file",
        inputPath,
        outputPath,
        privateKeyPath: saved.privateKeyPath,
      };
      await rejectedCalls(workflow, "decrypt", [
        { args: { ...decrypt, privateKeyBase64: "AA==" }, message: "not both" },
        {
          args: { ...decrypt, ciphertextBase64: "AA==" },
          message: "File mode requires",
        },
        {
          args: { ...decrypt, inputPath: undefined },
          message: "File mode requires",
        },
        {
          args: { ...decrypt, outputPath: undefined },
          message: "File mode requires",
        },
        {
          args: { ...decrypt, privateKeyPath: undefined },
          message: "File mode requires",
        },
        {
          args: { ...decrypt, privateKeyPath: shortKey },
          message: "Private key file must contain exactly 3168 bytes",
        },
        {
          args: {
            ...decrypt,
            privateKeyPath: `${workflow.root}/missing.private`,
          },
          message: "No such file",
        },
        {
          args: { ...decrypt, inputPath: workflow.root },
          message: "regular file",
        },
        {
          args: { ...decrypt, inputPath: oversized },
          message: "File exceeds configured MCP limit of 4096 bytes",
        },
      ]);
      await assertAbsent(outputPath);
      assertEquals(await Deno.readTextFile(inputPath), "small input");
      assertEquals(
        await directoryEntries(workflow.root),
        "identity.kem.private\nidentity.public.json\nidentity.sign.private\ninput.txt\nlarge.bin\nshort.private",
      );
    },
  );
});

Deno.test("MCP tools surface schema-invalid arguments as observable errors", async () => {
  await withWorkflow({}, async (workflow) => {
    const material = await workflow.identity();
    const encrypt = {
      identityJson: JSON.stringify(material.publicIdentity),
      trustedFingerprint: material.publicIdentity.fingerprint,
      plaintextBase64: "AA==",
    };
    const cases: Array<
      { name: ToolName; args: Record<string, unknown>; field: string }
    > = [
      {
        name: "generate_identity",
        args: { returnPrivateKeys: "true" },
        field: "returnPrivateKeys",
      },
      {
        name: "generate_identity",
        args: { outputDirectory: "" },
        field: "outputDirectory",
      },
      {
        name: "verify_identity",
        args: { identityJson: encrypt.identityJson },
        field: "trustedFingerprint",
      },
      {
        name: "verify_identity",
        args: {
          identityJson: "x".repeat(64 * 1024 + 1),
          trustedFingerprint: encrypt.trustedFingerprint,
        },
        field: "identityJson",
      },
      { name: "encrypt", args: { ...encrypt, mode: "stream" }, field: "mode" },
      {
        name: "encrypt",
        args: { ...encrypt, plaintextBase64: 42 },
        field: "plaintextBase64",
      },
      {
        name: "encrypt",
        args: { ...encrypt, trustedFingerprint: "g".repeat(64) },
        field: "trustedFingerprint",
      },
      {
        name: "encrypt",
        args: { ...encrypt, chunkSize: 1023 },
        field: "chunkSize",
      },
      {
        name: "encrypt",
        args: { ...encrypt, chunkSize: 1024.5 },
        field: "chunkSize",
      },
      {
        name: "encrypt",
        args: { ...encrypt, chunkSize: 4 * 1024 * 1024 + 1 },
        field: "chunkSize",
      },
      {
        name: "decrypt",
        args: { ciphertextBase64: "AA==", privateKeyBase64: 42 },
        field: "privateKeyBase64",
      },
      {
        name: "decrypt",
        args: {
          ciphertextBase64: "AA==",
          privateKeyBase64: "A".repeat(16 * 1024 + 1),
        },
        field: "privateKeyBase64",
      },
      {
        name: "decrypt",
        args: { ciphertextBase64: "AA==", expectedFingerprint: "short" },
        field: "expectedFingerprint",
      },
    ];
    for (const { name, args, field } of cases) {
      const reply = await workflow.call(name, args);
      assertToolError(reply, "Input validation error");
      assertToolError(reply, field);
    }
    assertEquals(await directoryEntries(workflow.root), "");
  });
});
