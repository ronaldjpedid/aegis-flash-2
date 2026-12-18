import {
  decryptFile,
  encryptFile,
  generateFlashIdentity,
  saveFlashIdentity,
} from "../src/index.ts";
import { KEM } from "../src/vendor/pqclean/wasm/index.ts";
import { assert, assertBytesEqual, assertRejects } from "./helpers.ts";

Deno.test("file APIs stream round-trip and save private files owner-only", async () => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-files-" });
  const material = await generateFlashIdentity();
  try {
    const saved = await saveFlashIdentity(`${directory}/keys`, material);
    const sourcePath = `${directory}/input.bin`;
    const encryptedPath = `${directory}/input.aegis`;
    const decryptedPath = `${directory}/output.bin`;
    const plaintext = Uint8Array.from(
      { length: 10_113 },
      (_, index) => (index * 7) % 256,
    );
    await Deno.writeFile(sourcePath, plaintext);
    await encryptFile(
      sourcePath,
      encryptedPath,
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: 1024 },
    );
    const privateKey = await Deno.readFile(saved.kemPrivateKeyPath);
    try {
      await decryptFile(
        encryptedPath,
        decryptedPath,
        privateKey,
        material.publicIdentity.fingerprint,
      );
    } finally {
      privateKey.fill(0);
    }
    assertBytesEqual(await Deno.readFile(decryptedPath), plaintext);

    if (Deno.build.os !== "windows") {
      const privateStat = await Deno.stat(saved.kemPrivateKeyPath);
      assert(
        (privateStat.mode! & 0o777) === 0o600,
        "private key permissions must be 0600",
      );
    }
    await assertRejects(
      () => saveFlashIdentity(`${directory}/keys`, material),
      "Refusing to overwrite",
    );
    await assertRejects(
      () =>
        encryptFile(
          sourcePath,
          encryptedPath,
          material.publicIdentity,
          material.publicIdentity.fingerprint,
        ),
      "already exists",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("failed file decryption never leaves partial plaintext or temporary files", async () => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-failure-" });
  const recipient = await generateFlashIdentity();
  const other = await generateFlashIdentity();
  try {
    const inputPath = `${directory}/input.bin`;
    const encryptedPath = `${directory}/input.aegis`;
    const outputPath = `${directory}/partial.bin`;
    await Deno.writeFile(
      inputPath,
      new TextEncoder().encode("confidential contents"),
    );
    await encryptFile(
      inputPath,
      encryptedPath,
      recipient.publicIdentity,
      recipient.publicIdentity.fingerprint,
    );
    await assertRejects(
      () => decryptFile(encryptedPath, outputPath, other.kemPrivateKey),
      "authentication",
    );
    try {
      await Deno.stat(outputPath);
      throw new Error("Failed decryption created an output file");
    } catch (error) {
      assert(
        error instanceof Deno.errors.NotFound,
        "partial output should not exist",
      );
    }
    for await (const entry of Deno.readDir(directory)) {
      assert(
        !entry.name.endsWith(".tmp"),
        `temporary file was not cleaned: ${entry.name}`,
      );
    }
  } finally {
    recipient.kemPrivateKey.fill(0);
    recipient.signingPrivateKey.fill(0);
    other.kemPrivateKey.fill(0);
    other.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("file API rejects same input and output and enforces streaming limits", async () => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-limits-" });
  const material = await generateFlashIdentity();
  try {
    const sourcePath = `${directory}/same.bin`;
    await Deno.writeFile(sourcePath, new Uint8Array(1025));
    await assertRejects(
      () =>
        encryptFile(
          sourcePath,
          sourcePath,
          material.publicIdentity,
          material.publicIdentity.fingerprint,
        ),
      "must be different",
    );
    await assertRejects(
      () =>
        encryptFile(
          sourcePath,
          `${directory}/too-large.aegis`,
          material.publicIdentity,
          material.publicIdentity.fingerprint,
          { maxInputBytes: 1024 },
        ),
      "file limit",
    );
    const entries = [];
    for await (const entry of Deno.readDir(directory)) entries.push(entry.name);
    assert(
      !entries.some((name) => name.includes("too-large.aegis")),
      "failed encryption left an output or temp file",
    );
    assert(
      new KEM("ml-kem-1024").privateKeySize > 0,
      "ML-KEM metadata did not load",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});
