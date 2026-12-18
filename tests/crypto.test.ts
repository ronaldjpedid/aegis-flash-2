import {
  assertTrustedFlashIdentity,
  decryptBytes,
  decryptStream,
  encryptBytes,
  encryptStream,
  generateFlashIdentity,
  verifyFlashIdentity,
} from "../src/index.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
  collectWritable,
  concat,
  readableFromChunks,
} from "./helpers.ts";

Deno.test("flash identity generation binds ML-KEM key to ML-DSA signature", async () => {
  const material = await generateFlashIdentity();
  try {
    const verified = await verifyFlashIdentity(material.publicIdentity);
    assertEquals(verified.fingerprint, material.publicIdentity.fingerprint);
    await assertTrustedFlashIdentity(
      verified,
      verified.fingerprint.toUpperCase(),
    );
    await assertRejects(
      () => assertTrustedFlashIdentity(verified, "0".repeat(64)),
      "trusted fingerprint",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("identity parsing rejects extra fields and non-canonical base64", async () => {
  const material = await generateFlashIdentity();
  try {
    await assertRejects(
      () =>
        verifyFlashIdentity({ ...material.publicIdentity, unexpected: true }),
      "unexpected fields",
    );
    await assertRejects(
      () =>
        verifyFlashIdentity({
          ...material.publicIdentity,
          kemPublicKey: "%%%",
        }),
      "base64",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("byte encryption round-trips empty, binary, and multi-chunk plaintext", async () => {
  const material = await generateFlashIdentity();
  try {
    const fingerprint = material.publicIdentity.fingerprint;
    for (
      const plaintext of [
        new Uint8Array(),
        Uint8Array.from([0, 255, 0, 128, 13, 10]),
        Uint8Array.from({ length: 1024 * 2 + 37 }, (_, index) => index % 251),
      ]
    ) {
      const ciphertext = await encryptBytes(
        plaintext,
        material.publicIdentity,
        fingerprint,
        { chunkSize: 1024 },
      );
      const decrypted = await decryptBytes(
        ciphertext,
        material.kemPrivateKey,
        fingerprint,
      );
      assertBytesEqual(decrypted, plaintext);
    }
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("stream encryption handles irregular source chunk boundaries", async () => {
  const material = await generateFlashIdentity();
  try {
    const plaintext = Uint8Array.from(
      { length: 19_777 },
      (_, index) => (index * 17) % 256,
    );
    const sourceChunks = [
      plaintext.slice(0, 1),
      plaintext.slice(1, 1000),
      plaintext.slice(1000, 4099),
      plaintext.slice(4099),
    ];
    const encryptedParts: Uint8Array[] = [];
    await encryptStream(
      readableFromChunks(sourceChunks),
      collectWritable(encryptedParts),
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: 4096 },
    );
    const decryptedParts: Uint8Array[] = [];
    await decryptStream(
      readableFromChunks([concat(encryptedParts)]),
      collectWritable(decryptedParts),
      material.kemPrivateKey,
    );
    assertBytesEqual(concat(decryptedParts), plaintext);
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("decrypt rejects wrong keys, wrong identity, tampering, truncation, and trailing data", async () => {
  const recipient = await generateFlashIdentity();
  const other = await generateFlashIdentity();
  try {
    const plaintext = new TextEncoder().encode("authenticated container test");
    const encrypted = await encryptBytes(
      plaintext,
      recipient.publicIdentity,
      recipient.publicIdentity.fingerprint,
      { chunkSize: 1024 },
    );
    await assertRejects(
      () => decryptBytes(encrypted, other.kemPrivateKey),
      "authentication",
    );
    await assertRejects(
      () =>
        decryptBytes(
          encrypted,
          recipient.kemPrivateKey,
          other.publicIdentity.fingerprint,
        ),
      "different flash identity",
    );

    const tampered = encrypted.slice();
    tampered[1625] ^= 0x80;
    await assertRejects(
      () => decryptBytes(tampered, recipient.kemPrivateKey),
      "authentication",
    );
    await assertRejects(
      () => decryptBytes(encrypted.slice(0, -1), recipient.kemPrivateKey),
      "Truncated",
    );
    await assertRejects(
      () =>
        decryptBytes(
          concat([encrypted, Uint8Array.of(0)]),
          recipient.kemPrivateKey,
        ),
      "Trailing bytes",
    );
  } finally {
    recipient.kemPrivateKey.fill(0);
    recipient.signingPrivateKey.fill(0);
    other.kemPrivateKey.fill(0);
    other.signingPrivateKey.fill(0);
  }
});

Deno.test("container parser rejects unsupported versions, chunk sizes, and key lengths", async () => {
  const material = await generateFlashIdentity();
  try {
    const encrypted = await encryptBytes(
      Uint8Array.of(1),
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: 1024 },
    );
    const wrongVersion = encrypted.slice();
    wrongVersion[8] = 9;
    await assertRejects(
      () => decryptBytes(wrongVersion, material.kemPrivateKey),
      "version",
    );

    const badChunkSize = encrypted.slice();
    new DataView(badChunkSize.buffer).setUint32(10, 512, false);
    await assertRejects(
      () => decryptBytes(badChunkSize, material.kemPrivateKey),
      "Chunk size",
    );

    await assertRejects(
      () => decryptBytes(encrypted, material.kemPrivateKey.slice(1)),
      "private key",
    );
    await assertRejects(
      () =>
        encryptBytes(
          Uint8Array.of(1),
          material.publicIdentity,
          material.publicIdentity.fingerprint,
          { chunkSize: 1000 },
        ),
      "Chunk size",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("byte-array API enforces its plaintext limit", async () => {
  const material = await generateFlashIdentity();
  try {
    await assertRejects(
      () =>
        encryptBytes(
          new Uint8Array(16 * 1024 * 1024 + 1),
          material.publicIdentity,
          material.publicIdentity.fingerprint,
        ),
      "Byte-array API limit",
    );
    assert(
      material.kemPrivateKey.length > 0,
      "generated private key is unexpectedly empty",
    );
  } finally {
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});
