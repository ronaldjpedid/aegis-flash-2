import {
  decryptBytes,
  decryptStream,
  encryptBytes,
  encryptStream,
  MAX_BYTE_ARRAY_SIZE,
  MAX_CHUNK_SIZE,
} from "../src/container.ts";
import { generateFlashIdentity } from "../src/identity.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
  collectWritable,
  concat,
  readableFromChunks,
} from "./helpers.ts";

// Wire-format offsets, deliberately independent of private parser constants.
const FIXED_HEADER_LENGTH = 52;
const FRAME_HEADER_LENGTH = 5;
const TAG_LENGTH = 16;
const CHUNK_SIZE = 1024;

function framesOf(
  ciphertext: Uint8Array,
): Array<{ offset: number; end: number; length: number }> {
  const view = new DataView(
    ciphertext.buffer,
    ciphertext.byteOffset,
    ciphertext.byteLength,
  );
  const frames: Array<{ offset: number; end: number; length: number }> = [];
  let offset = FIXED_HEADER_LENGTH + view.getUint16(50, false);
  while (offset < ciphertext.length) {
    const length = view.getUint32(offset + 1, false);
    const end = offset + FRAME_HEADER_LENGTH + length + TAG_LENGTH;
    assert(end <= ciphertext.length, "Generated fixture has a truncated frame");
    frames.push({ offset, end, length });
    offset = end;
  }
  assertEquals(offset, ciphertext.length);
  assertEquals(
    ciphertext[frames.at(-1)!.offset],
    1,
    "Fixture is missing a final frame",
  );
  return frames;
}

async function assertStreamRejected(
  ciphertext: Uint8Array,
  key: Uint8Array,
  message: string,
  expectedPrefix: Uint8Array,
): Promise<void> {
  const parts: Uint8Array[] = [];
  let closed = false;
  let aborted: unknown;
  const source = readableFromChunks([
    new Uint8Array(),
    ciphertext.slice(0, 17),
    new Uint8Array(),
    ciphertext.slice(17, 53),
    ciphertext.slice(53),
  ]);
  const destination = new WritableStream<Uint8Array>({
    write(chunk) {
      parts.push(chunk.slice());
    },
    close() {
      closed = true;
    },
    abort(reason) {
      aborted = reason;
    },
  });
  try {
    const error = await assertRejects(
      () => decryptStream(source, destination, key),
      message,
    );
    assertEquals(
      aborted,
      error,
      "Rejected decryption did not abort the destination with the original error",
    );
    assert(
      !closed,
      "Rejected decryption closed the destination as if successful",
    );
    assert(
      !source.locked && !destination.locked,
      "Rejected decryption leaked stream locks",
    );
    const actual = concat(parts);
    try {
      assertBytesEqual(
        actual,
        expectedPrefix,
        "Decryption released an unexpected plaintext prefix",
      );
    } finally {
      actual.fill(0);
    }
  } finally {
    for (const part of parts) part.fill(0);
  }
}

Deno.test("container rejects malformed magic, suite, KEM lengths and header truncation", async (t) => {
  const material = await generateFlashIdentity();
  const plaintext = Uint8Array.of(11, 22, 33);
  try {
    const ciphertext = await encryptBytes(
      plaintext,
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: CHUNK_SIZE },
    );
    const cases: Array<
      { name: string; mutate: (bytes: Uint8Array) => Uint8Array; error: string }
    > = [
      ...[0, 7].map((offset) => ({
        name: `magic byte ${offset}`,
        mutate: (bytes: Uint8Array) => {
          bytes[offset] ^= 1;
          return bytes;
        },
        error: "Unrecognized Aegis Flash encrypted container",
      })),
      ...[0, 2, 255].map((suite) => ({
        name: `suite ${suite}`,
        mutate: (bytes: Uint8Array) => {
          bytes[9] = suite;
          return bytes;
        },
        error: "Unsupported encrypted container cipher suite",
      })),
      ...[0, 1567, 1569, 65535].map((length) => ({
        name: `KEM ciphertext length ${length}`,
        mutate: (bytes: Uint8Array) => {
          new DataView(bytes.buffer).setUint16(50, length, false);
          return bytes;
        },
        error: "Invalid ML-KEM ciphertext length in container header",
      })),
      {
        name: "oversized chunk",
        mutate: (bytes) => {
          new DataView(bytes.buffer).setUint32(10, MAX_CHUNK_SIZE + 1, false);
          return bytes;
        },
        error: "Chunk size must be an integer",
      },
      ...[0, FIXED_HEADER_LENGTH - 1].map((end) => ({
        name: `fixed header truncated at ${end}`,
        mutate: (bytes: Uint8Array) => bytes.slice(0, end),
        error: "Truncated encrypted container while reading container header",
      })),
      ...[FIXED_HEADER_LENGTH, FIXED_HEADER_LENGTH + 1568 - 1].map((end) => ({
        name: `KEM ciphertext truncated at ${end}`,
        mutate: (bytes: Uint8Array) => bytes.slice(0, end),
        error: "Truncated encrypted container while reading ML-KEM ciphertext",
      })),
    ];
    for (const testCase of cases) {
      await t.step(testCase.name, async () => {
        await assertStreamRejected(
          testCase.mutate(ciphertext.slice()),
          material.kemPrivateKey,
          testCase.error,
          new Uint8Array(),
        );
      });
    }
  } finally {
    plaintext.fill(0);
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("container rejects malformed frame types, lengths and truncation at specific boundaries", async (t) => {
  const material = await generateFlashIdentity();
  const plaintext = Uint8Array.from(
    { length: CHUNK_SIZE * 2 + 37 },
    (_, index) => index % 251,
  );
  try {
    const ciphertext = await encryptBytes(
      plaintext,
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: CHUNK_SIZE },
    );
    const frames = framesOf(ciphertext);
    assertEquals(frames.length, 4);
    const first = frames[0];
    const second = frames[1];
    const final = frames[3];
    const cases: Array<
      {
        name: string;
        mutate: (bytes: Uint8Array) => Uint8Array;
        error: string;
        prefix: number;
      }
    > = [
      ...[2, 255].map((flag) => ({
        name: `unknown frame type ${flag}`,
        mutate: (bytes: Uint8Array) => {
          bytes[first.offset] = flag;
          return bytes;
        },
        error: "Unknown encrypted container frame type",
        prefix: 0,
      })),
      ...[0, CHUNK_SIZE + 1, 0xffff_ffff].map((length) => ({
        name: `data frame length ${length}`,
        mutate: (bytes: Uint8Array) => {
          new DataView(bytes.buffer).setUint32(first.offset + 1, length, false);
          return bytes;
        },
        error: "Invalid data frame length",
        prefix: 0,
      })),
      ...[1, 0xffff_ffff].map((length) => ({
        name: `final frame length ${length}`,
        mutate: (bytes: Uint8Array) => {
          new DataView(bytes.buffer).setUint32(final.offset + 1, length, false);
          return bytes;
        },
        error: "Invalid final frame length",
        prefix: plaintext.length,
      })),
      {
        name: "first frame header truncated",
        mutate: (bytes) => bytes.slice(0, first.offset + 4),
        error: "Truncated encrypted container while reading frame header",
        prefix: 0,
      },
      {
        name: "first authenticated payload truncated",
        mutate: (bytes) => bytes.slice(0, first.end - 1),
        error:
          "Truncated encrypted container while reading authenticated frame",
        prefix: 0,
      },
      {
        name: "second frame header truncated",
        mutate: (bytes) => bytes.slice(0, second.offset + 4),
        error: "Truncated encrypted container while reading frame header",
        prefix: CHUNK_SIZE,
      },
      {
        name: "final frame header truncated",
        mutate: (bytes) => bytes.slice(0, final.offset + 4),
        error: "Truncated encrypted container while reading frame header",
        prefix: plaintext.length,
      },
      {
        name: "entire final frame missing",
        mutate: (bytes) => bytes.slice(0, final.offset),
        error: "Truncated encrypted container while reading frame header",
        prefix: plaintext.length,
      },
    ];
    for (const testCase of cases) {
      await t.step(testCase.name, async () => {
        const malformed = testCase.mutate(ciphertext.slice());
        await assertStreamRejected(
          malformed,
          material.kemPrivateKey,
          testCase.error,
          plaintext.subarray(0, testCase.prefix),
        );
        await assertRejects(async () => {
          const result = await decryptBytes(malformed, material.kemPrivateKey);
          result.fill(0);
          return result;
        }, testCase.error);
      });
    }
  } finally {
    plaintext.fill(0);
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("container authentication binds frame order, replay and final placement to counters", async (t) => {
  const material = await generateFlashIdentity();
  const plaintext = new Uint8Array(CHUNK_SIZE * 3).fill(0x6a);
  try {
    const ciphertext = await encryptBytes(
      plaintext,
      material.publicIdentity,
      material.publicIdentity.fingerprint,
      { chunkSize: CHUNK_SIZE },
    );
    const frames = framesOf(ciphertext);
    assertEquals(frames.length, 4);
    const header = ciphertext.slice(0, frames[0].offset);
    const frameBytes = frames.map((frame) =>
      ciphertext.slice(frame.offset, frame.end)
    );
    // The first two plaintext chunks are identical: rejection must still bind position.
    for (
      const testCase of [
        { name: "swap data frames", order: [1, 0, 2, 3], prefix: 0 },
        {
          name: "replay first frame in second position",
          order: [0, 0, 1, 2, 3],
          prefix: CHUNK_SIZE,
        },
        { name: "drop first frame", order: [1, 2, 3], prefix: 0 },
        { name: "drop middle frame", order: [0, 2, 3], prefix: CHUNK_SIZE },
        { name: "final frame at counter zero", order: [3], prefix: 0 },
        {
          name: "premature authenticated final frame",
          order: [0, 3],
          prefix: CHUNK_SIZE,
        },
      ]
    ) {
      await t.step(testCase.name, async () => {
        const malformed = concat([
          header,
          ...testCase.order.map((index) => frameBytes[index]),
        ]);
        await assertStreamRejected(
          malformed,
          material.kemPrivateKey,
          "Container authentication failed",
          plaintext.subarray(0, testCase.prefix),
        );
      });
    }
  } finally {
    plaintext.fill(0);
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});

Deno.test("container byte decryption enforces input and cumulative output limits", async (t) => {
  const material = await generateFlashIdentity();
  const plaintext = new Uint8Array(MAX_BYTE_ARRAY_SIZE + 1).fill(0x71);
  try {
    await t.step("oversized ciphertext rejected before parsing", async () => {
      const ciphertext = new Uint8Array(
        MAX_BYTE_ARRAY_SIZE + 16 * 1024 * 1024 + 1,
      );
      const error = await assertRejects(
        () => decryptBytes(ciphertext, material.kemPrivateKey),
        "Encrypted byte-array API input exceeds its configured limit",
      );
      assert(
        error instanceof RangeError,
        "Oversized input was treated as a malformed header instead of a size violation",
      );
    });
    await t.step("valid stream one byte beyond byte-output limit", async () => {
      const encryptedParts: Uint8Array[] = [];
      await encryptStream(
        readableFromChunks([plaintext]),
        collectWritable(encryptedParts),
        material.publicIdentity,
        material.publicIdentity.fingerprint,
        { chunkSize: MAX_CHUNK_SIZE },
      );
      const ciphertext = concat(encryptedParts);
      let total = 0;
      let closed = false;
      // Establish that this is valid ciphertext, not an incidental parser/authentication failure.
      await decryptStream(
        readableFromChunks([ciphertext]),
        new WritableStream<Uint8Array>({
          write(chunk) {
            assertBytesEqual(
              chunk,
              plaintext.subarray(total, total + chunk.length),
            );
            total += chunk.length;
          },
          close() {
            closed = true;
          },
        }),
        material.kemPrivateKey,
      );
      assertEquals(total, MAX_BYTE_ARRAY_SIZE + 1);
      assert(closed, "Valid large stream did not authenticate its final frame");
      const error = await assertRejects(async () => {
        const result = await decryptBytes(ciphertext, material.kemPrivateKey);
        result.fill(0);
        return result;
      }, `Byte-array API output limit is ${MAX_BYTE_ARRAY_SIZE} bytes`);
      assert(
        error instanceof RangeError,
        "Cumulative output limit did not produce a range error",
      );
    });
  } finally {
    plaintext.fill(0);
    material.kemPrivateKey.fill(0);
    material.signingPrivateKey.fill(0);
  }
});
