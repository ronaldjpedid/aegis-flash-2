# TypeScript / Deno Public API

Import `src/index.ts` from a local checkout. Adjust this relative path to your
project layout; do not import obsolete modules or the internal vendor wrapper.
After 2.0.0 is actually published, use `deno add jsr:@ronaldjpedid/aegis-flash`
and import `@ronaldjpedid/aegis-flash`. Publication is not assumed here.

## Paired Identities

```ts
import {
  generateFlashIdentity,
  saveFlashIdentity,
} from "../aegis-flash/src/index.ts";

const material = await generateFlashIdentity();
try {
  await saveFlashIdentity("./keys", material);
  console.log(material.publicIdentity.fingerprint);
} finally {
  material.kemPrivateKey.fill(0);
  material.signingPrivateKey.fill(0);
}
```

`FlashIdentityMaterial` contains `publicIdentity`, `kemPrivateKey`, and
`signingPrivateKey`. `saveFlashIdentity` refuses existing key files and returns
`SavedFlashIdentity` paths: `publicIdentityPath`, `kemPrivateKeyPath`, and
`signingPrivateKeyPath`. Keys are unencrypted; POSIX private-key modes are `0600`.

`readPublicIdentity(path)` parses JSON but does not verify its cryptographic
contents or trust. `verifyFlashIdentity(value)` verifies structure, fingerprint,
and self-signature and returns a validated `FlashIdentityPublic` or throws.
`assertTrustedFlashIdentity(value, trustedFingerprint)` additionally checks an
independently authenticated 64-hex SHA-256 pin. Self-signature is not ownership.

## Byte Arrays (16 MiB Plaintext Limit)

```ts
import {
  assertTrustedFlashIdentity,
  decryptBytes,
  encryptBytes,
  readPrivateKey,
  readPublicIdentity,
} from "../aegis-flash/src/index.ts";

const identity = await readPublicIdentity("./keys/identity.public.json");
const trustedFingerprint = "<64-hex-fingerprint>"; // Authenticate out of band.
await assertTrustedFlashIdentity(identity, trustedFingerprint);
const privateKey = await readPrivateKey("./keys/identity.kem.private", 3168);
const plaintext = new TextEncoder().encode("confidential message");
try {
  const container = await encryptBytes(plaintext, identity, trustedFingerprint);
  const restored = await decryptBytes(container, privateKey, trustedFingerprint);
  try {
    // Consume restored only after decryptBytes has completed successfully.
    console.log(`Restored ${restored.length} bytes`);
  } finally {
    restored.fill(0);
  }
} finally {
  privateKey.fill(0);
  plaintext.fill(0);
}
```

Encryption returns a single versioned authenticated container, not ciphertext
plus a `.key` sidecar. Decryption returns plaintext only after final-frame and
trailing-data checks. The expected fingerprint pins the recipient, not a sender.

## Files and Streams

| Function | Arguments (in order) | Result |
|----------|----------------------|--------|
| `encryptBytes` | plaintext, recipient identity, trusted fingerprint, optional `{ chunkSize }` | `Promise<Uint8Array>` |
| `decryptBytes` | container, ML-KEM private key, optional expected fingerprint | `Promise<Uint8Array>` |
| `encryptFile` | input path, output path, recipient identity, trusted fingerprint, optional `{ chunkSize, force, maxInputBytes }` | `Promise<void>` |
| `decryptFile` | input path, output path, ML-KEM private key, optional expected fingerprint, optional `{ force, maxInputBytes }` | `Promise<void>` |
| `encryptStream` | readable, writable, recipient identity, trusted fingerprint, optional `{ chunkSize }` | `Promise<void>` |
| `decryptStream` | readable, writable, ML-KEM private key, optional expected fingerprint | `Promise<void>` |

Streams use `ReadableStream<Uint8Array>` and `WritableStream<Uint8Array>`.
Chunks range from `MIN_CHUNK_SIZE` (1024) to `MAX_CHUNK_SIZE` (4194304), with
`DEFAULT_CHUNK_SIZE` as the default. `MAX_BYTE_ARRAY_SIZE` is 16 MiB.

File helpers write mode-`0600` temporary outputs and commit only on success.
Output directories must already exist. `force` defaults to false; `maxInputBytes`
limits bytes read from the input (container bytes for decryption).

Stream decryption can emit earlier authenticated chunks before a later
authentication, truncation, or final-marker failure. Stage the entire result
until the promise resolves, or use `decryptFile` for atomic file output.

## Public Surface and Permissions

The entry point also exports `CONTAINER_VERSION`, `KEM_ALGORITHM`,
`SIGNATURE_ALGORITHM`, `encodeBase64`, `decodeBase64`, and the identity/path
types described above. It does not export an agent pool or file-signing API.

- Importing the crypto module loads `wasm/gen/aegis-pqc.wasm` and
  `wasm/gen/algorithms.json`, requiring read permission for those assets.
- Identity persistence requires read/write permission for the key directory.
- File operations require read access to keys/inputs and output directories,
  plus write access to output directories. Keep permissions narrowly scoped.
- Byte-array and stream cryptography need asset reads, not subprocess or
  network permission; stream sources/sinks may have their own I/O requirements.
- Clear caller-owned private-key/plaintext buffers after use. Buffer fills are
  best-effort hygiene, not a guarantee that all runtime/OS copies are erased.
