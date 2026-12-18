import { KEM } from "./vendor/pqclean/wasm/index.ts";
import {
  assertTrustedFlashIdentity,
  decodeBase64,
  KEM_ALGORITHM,
} from "./identity.ts";

export const CONTAINER_VERSION = 1;
export const DEFAULT_CHUNK_SIZE = 64 * 1024;
export const MIN_CHUNK_SIZE = 1024;
export const MAX_CHUNK_SIZE = 4 * 1024 * 1024;
export const MAX_BYTE_ARRAY_SIZE = 16 * 1024 * 1024;

const MAGIC = new Uint8Array([0x41, 0x45, 0x47, 0x49, 0x53, 0x46, 0x4c, 0x48]);
const SUITE_ID = 1;
const HEADER_FIXED_LENGTH = 52;
const KEM_CIPHERTEXT_LENGTH = 1568;
const GCM_TAG_LENGTH = 16;
const DATA_FRAME = 0;
const FINAL_FRAME = 1;
const MAX_COUNTER = 0xffff_ffff_ffff_ffffn;
const encoder = new TextEncoder();
const HKDF_INFO = encoder.encode("AEGIS-FLASH-CONTAINER-V1");

export interface EncryptOptions {
  chunkSize?: number;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

function hexToBytes(value: string): Uint8Array {
  if (!/^[a-f0-9]{64}$/.test(value)) {
    throw new TypeError("Invalid identity fingerprint");
  }
  const result = new Uint8Array(32);
  for (let index = 0; index < result.length; index++) {
    result[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return result;
}

function bytesToHex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

function validateChunkSize(value: number): void {
  if (
    !Number.isSafeInteger(value) ||
    value < MIN_CHUNK_SIZE ||
    value > MAX_CHUNK_SIZE
  ) {
    throw new RangeError(
      `Chunk size must be an integer from ${MIN_CHUNK_SIZE} to ${MAX_CHUNK_SIZE} bytes`,
    );
  }
}

async function deriveAesKey(
  sharedSecret: Uint8Array,
  header: Uint8Array,
): Promise<CryptoKey> {
  const secretBuffer = toArrayBuffer(sharedSecret);
  const salt = new Uint8Array(
    await crypto.subtle.digest("SHA-256", toArrayBuffer(header)),
  );
  try {
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      secretBuffer,
      { name: "HKDF" },
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toArrayBuffer(salt),
        info: toArrayBuffer(HKDF_INFO),
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    new Uint8Array(secretBuffer).fill(0);
    salt.fill(0);
  }
}

function createHeader(
  chunkSize: number,
  noncePrefix: Uint8Array,
  fingerprint: string,
  kemCiphertext: Uint8Array,
): Uint8Array {
  if (kemCiphertext.length !== KEM_CIPHERTEXT_LENGTH) {
    throw new TypeError("ML-KEM-1024 ciphertext has an invalid length");
  }
  const header = new Uint8Array(HEADER_FIXED_LENGTH + kemCiphertext.length);
  header.set(MAGIC, 0);
  header[8] = CONTAINER_VERSION;
  header[9] = SUITE_ID;
  new DataView(header.buffer).setUint32(10, chunkSize, false);
  header.set(noncePrefix, 14);
  header.set(hexToBytes(fingerprint), 18);
  new DataView(header.buffer).setUint16(50, kemCiphertext.length, false);
  header.set(kemCiphertext, HEADER_FIXED_LENGTH);
  return header;
}

function createNonce(prefix: Uint8Array, counter: bigint): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(prefix, 0);
  new DataView(nonce.buffer).setBigUint64(4, counter, false);
  return nonce;
}

function createCounterBytes(counter: bigint): Uint8Array {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, counter, false);
  return bytes;
}

function createFrameHeader(flag: number, length: number): Uint8Array {
  const frameHeader = new Uint8Array(5);
  frameHeader[0] = flag;
  new DataView(frameHeader.buffer).setUint32(1, length, false);
  return frameHeader;
}

function frameAad(
  header: Uint8Array,
  counter: bigint,
  frameHeader: Uint8Array,
): Uint8Array {
  return concatBytes(header, createCounterBytes(counter), frameHeader);
}

async function* fixedSizeChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  chunkSize: number,
): AsyncGenerator<Uint8Array> {
  let buffer = new Uint8Array(chunkSize);
  let used = 0;
  while (true) {
    const result = await reader.read();
    if (result.done) break;
    if (!(result.value instanceof Uint8Array)) {
      throw new TypeError(
        "Encryption input stream must yield Uint8Array chunks",
      );
    }
    let sourceOffset = 0;
    while (sourceOffset < result.value.length) {
      const count = Math.min(
        chunkSize - used,
        result.value.length - sourceOffset,
      );
      buffer.set(
        result.value.subarray(sourceOffset, sourceOffset + count),
        used,
      );
      used += count;
      sourceOffset += count;
      if (used === chunkSize) {
        yield buffer;
        buffer = new Uint8Array(chunkSize);
        used = 0;
      }
    }
  }
  if (used > 0) yield buffer.slice(0, used);
}

class StreamByteReader {
  private pending: Uint8Array | undefined;

  constructor(
    private readonly reader: ReadableStreamDefaultReader<Uint8Array>,
  ) {}

  async read(): Promise<ReadableStreamReadResult<Uint8Array>> {
    if (this.pending) {
      const value = this.pending;
      this.pending = undefined;
      return { value, done: false };
    }
    return await this.reader.read();
  }

  async readExact(length: number, context: string): Promise<Uint8Array> {
    const result = new Uint8Array(length);
    let offset = 0;
    while (offset < length) {
      const part = await this.read();
      if (part.done) {
        throw new Error(
          `Truncated encrypted container while reading ${context}`,
        );
      }
      if (!(part.value instanceof Uint8Array)) {
        throw new TypeError(
          "Decryption input stream must yield Uint8Array chunks",
        );
      }
      if (part.value.length === 0) continue;
      const count = Math.min(length - offset, part.value.length);
      result.set(part.value.subarray(0, count), offset);
      offset += count;
      if (count < part.value.length) this.pending = part.value.slice(count);
    }
    return result;
  }

  async ensureEnd(): Promise<void> {
    while (true) {
      const result = await this.read();
      if (result.done) return;
      if (result.value.length > 0) {
        throw new Error("Trailing bytes after encrypted container final frame");
      }
    }
  }

  cancel(reason: unknown): Promise<void> {
    return this.reader.cancel(reason);
  }

  releaseLock(): void {
    this.reader.releaseLock();
  }
}

export async function encryptStream(
  plaintext: ReadableStream<Uint8Array>,
  destination: WritableStream<Uint8Array>,
  recipientIdentity: unknown,
  trustedFingerprint: string,
  options: EncryptOptions = {},
): Promise<void> {
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  validateChunkSize(chunkSize);
  const identity = await assertTrustedFlashIdentity(
    recipientIdentity,
    trustedFingerprint,
  );
  const publicKey = decodeBase64(identity.kemPublicKey, "ML-KEM public key");
  const kem = new KEM(KEM_ALGORITHM);
  if (publicKey.length !== kem.publicKeySize) {
    throw new TypeError("ML-KEM public key has an invalid length");
  }

  const reader = plaintext.getReader();
  const writer = destination.getWriter();
  let sharedSecret: Uint8Array | undefined;
  try {
    const encapsulated = await kem.encapsulate(publicKey);
    sharedSecret = encapsulated.sharedSecret;
    const noncePrefix = crypto.getRandomValues(new Uint8Array(4));
    const header = createHeader(
      chunkSize,
      noncePrefix,
      identity.fingerprint,
      encapsulated.ciphertext,
    );
    const key = await deriveAesKey(sharedSecret, header);
    sharedSecret.fill(0);
    sharedSecret = undefined;
    await writer.write(header);

    let counter = 0n;
    for await (const chunk of fixedSizeChunks(reader, chunkSize)) {
      if (counter > MAX_COUNTER) {
        throw new RangeError(
          "Encrypted container exceeds the supported chunk count",
        );
      }
      const frameHeader = createFrameHeader(DATA_FRAME, chunk.length);
      const plaintextBuffer = toArrayBuffer(chunk);
      let encrypted: Uint8Array;
      try {
        encrypted = new Uint8Array(
          await crypto.subtle.encrypt(
            {
              name: "AES-GCM",
              iv: toArrayBuffer(createNonce(noncePrefix, counter)),
              additionalData: toArrayBuffer(
                frameAad(header, counter, frameHeader),
              ),
              tagLength: 128,
            },
            key,
            plaintextBuffer,
          ),
        );
      } finally {
        new Uint8Array(plaintextBuffer).fill(0);
        chunk.fill(0);
      }
      await writer.write(concatBytes(frameHeader, encrypted));
      counter++;
    }

    if (counter > MAX_COUNTER) {
      throw new RangeError(
        "Encrypted container exceeds the supported chunk count",
      );
    }
    const finalHeader = createFrameHeader(FINAL_FRAME, 0);
    const finalTag = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(createNonce(noncePrefix, counter)),
          additionalData: toArrayBuffer(frameAad(header, counter, finalHeader)),
          tagLength: 128,
        },
        key,
        new Uint8Array(0),
      ),
    );
    await writer.write(concatBytes(finalHeader, finalTag));
    await writer.close();
  } catch (error) {
    sharedSecret?.fill(0);
    await reader.cancel(error).catch(() => undefined);
    await writer.abort(error).catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
    writer.releaseLock();
  }
}

export async function decryptStream(
  encrypted: ReadableStream<Uint8Array>,
  destination: WritableStream<Uint8Array>,
  kemPrivateKey: Uint8Array,
  expectedFingerprint?: string,
): Promise<void> {
  const kem = new KEM(KEM_ALGORITHM);
  if (kemPrivateKey.length !== kem.privateKeySize) {
    throw new TypeError(
      `ML-KEM private key must be ${kem.privateKeySize} bytes`,
    );
  }
  if (
    expectedFingerprint !== undefined &&
    !/^[a-fA-F0-9]{64}$/.test(expectedFingerprint)
  ) {
    throw new TypeError(
      "Expected fingerprint must be 64 hexadecimal characters",
    );
  }

  const reader = new StreamByteReader(encrypted.getReader());
  const writer = destination.getWriter();
  let sharedSecret: Uint8Array | undefined;
  try {
    const fixedHeader = await reader.readExact(
      HEADER_FIXED_LENGTH,
      "container header",
    );
    if (!MAGIC.every((byte, index) => fixedHeader[index] === byte)) {
      throw new Error("Unrecognized Aegis Flash encrypted container");
    }
    if (fixedHeader[8] !== CONTAINER_VERSION) {
      throw new Error("Unsupported encrypted container version");
    }
    if (fixedHeader[9] !== SUITE_ID) {
      throw new Error("Unsupported encrypted container cipher suite");
    }
    const view = new DataView(
      fixedHeader.buffer,
      fixedHeader.byteOffset,
      fixedHeader.byteLength,
    );
    const chunkSize = view.getUint32(10, false);
    validateChunkSize(chunkSize);
    const noncePrefix = fixedHeader.slice(14, 18);
    const recipientFingerprint = bytesToHex(fixedHeader.slice(18, 50));
    if (
      expectedFingerprint &&
      recipientFingerprint !== expectedFingerprint.toLowerCase()
    ) {
      throw new Error(
        "Encrypted container is addressed to a different flash identity",
      );
    }
    const kemCiphertextLength = view.getUint16(50, false);
    if (kemCiphertextLength !== KEM_CIPHERTEXT_LENGTH) {
      throw new Error("Invalid ML-KEM ciphertext length in container header");
    }
    const kemCiphertext = await reader.readExact(
      kemCiphertextLength,
      "ML-KEM ciphertext",
    );
    const header = concatBytes(fixedHeader, kemCiphertext);

    const decapsulated = await kem.decapsulate(kemCiphertext, kemPrivateKey);
    sharedSecret = decapsulated.sharedSecret;
    const key = await deriveAesKey(sharedSecret, header);
    sharedSecret.fill(0);
    sharedSecret = undefined;

    let counter = 0n;
    while (true) {
      if (counter > MAX_COUNTER) {
        throw new RangeError(
          "Encrypted container exceeds the supported chunk count",
        );
      }
      const frameHeader = await reader.readExact(5, "frame header");
      const flag = frameHeader[0];
      const length = new DataView(
        frameHeader.buffer,
        frameHeader.byteOffset,
        frameHeader.byteLength,
      )
        .getUint32(1, false);
      if (flag === DATA_FRAME) {
        if (length === 0 || length > chunkSize) {
          throw new Error("Invalid data frame length");
        }
      } else if (flag === FINAL_FRAME) {
        if (length !== 0) throw new Error("Invalid final frame length");
      } else {
        throw new Error("Unknown encrypted container frame type");
      }

      const payload = await reader.readExact(
        length + GCM_TAG_LENGTH,
        "authenticated frame",
      );
      let plaintext: Uint8Array;
      try {
        plaintext = new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: "AES-GCM",
              iv: toArrayBuffer(createNonce(noncePrefix, counter)),
              additionalData: toArrayBuffer(
                frameAad(header, counter, frameHeader),
              ),
              tagLength: 128,
            },
            key,
            toArrayBuffer(payload),
          ),
        );
      } catch {
        throw new Error(
          "Container authentication failed: wrong key or modified data",
        );
      }
      counter++;
      if (flag === FINAL_FRAME) {
        plaintext.fill(0);
        await reader.ensureEnd();
        break;
      }
      await writer.write(plaintext);
      plaintext.fill(0);
    }
    await writer.close();
  } catch (error) {
    sharedSecret?.fill(0);
    await reader.cancel(error).catch(() => undefined);
    await writer.abort(error).catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
    writer.releaseLock();
  }
}

function readableFromBytes(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

export async function encryptBytes(
  plaintext: Uint8Array,
  recipientIdentity: unknown,
  trustedFingerprint: string,
  options: EncryptOptions = {},
): Promise<Uint8Array> {
  if (plaintext.length > MAX_BYTE_ARRAY_SIZE) {
    throw new RangeError(
      `Byte-array API limit is ${MAX_BYTE_ARRAY_SIZE} bytes; use encryptStream for larger data`,
    );
  }
  const parts: Uint8Array[] = [];
  const sink = new WritableStream<Uint8Array>({
    write(chunk) {
      parts.push(chunk.slice());
    },
  });
  await encryptStream(
    readableFromBytes(plaintext.slice()),
    sink,
    recipientIdentity,
    trustedFingerprint,
    options,
  );
  return concatBytes(...parts);
}

export async function decryptBytes(
  ciphertext: Uint8Array,
  kemPrivateKey: Uint8Array,
  expectedFingerprint?: string,
): Promise<Uint8Array> {
  if (ciphertext.length > MAX_BYTE_ARRAY_SIZE + 16 * 1024 * 1024) {
    throw new RangeError(
      "Encrypted byte-array API input exceeds its configured limit; use decryptStream for larger data",
    );
  }
  const parts: Uint8Array[] = [];
  let total = 0;
  const sink = new WritableStream<Uint8Array>({
    write(chunk) {
      total += chunk.length;
      if (total > MAX_BYTE_ARRAY_SIZE) {
        throw new RangeError(
          `Byte-array API output limit is ${MAX_BYTE_ARRAY_SIZE} bytes`,
        );
      }
      parts.push(chunk.slice());
    },
  });
  await decryptStream(
    readableFromBytes(ciphertext.slice()),
    sink,
    kemPrivateKey,
    expectedFingerprint,
  );
  return concatBytes(...parts);
}
