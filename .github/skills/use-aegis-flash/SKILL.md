---
name: use-aegis-flash
description: "Use when integrating AEGIS Flash 2.x into another project: Deno library imports, CLI subprocess calls from Deno or other runtimes, paired ML-KEM-1024 / ML-DSA-44 identity generation and verification, trusted recipient fingerprints, and authenticated file or byte-array encryption/decryption. The product runtime is Deno-only."
argument-hint: "Describe the integration (e.g. encrypt files, verify an identity, use the Deno API)"
---

# Use AEGIS Flash in Another Project

AEGIS Flash 2.x is a Deno-only library, CLI, and optional MCP server. It pairs
ML-KEM-1024 and ML-DSA-44 public keys in a self-signed identity. File encryption
uses HKDF-SHA-256 and AES-256-GCM in a versioned, chunk-authenticated container.
The WASM artifact uses pinned mlkem-native and mldsa-native sources, not the old
PQClean binary. See the [README](../../../README.md) and
[build guide](../../../wasm/BUILDING.md).

## When to Use This Skill

- Importing the public API into a Deno project.
- Calling the Deno CLI as a subprocess from another runtime, including Node.js.
- Generating paired identities and verifying independently trusted fingerprints.
- Encrypting/decrypting files, streams, or bounded byte arrays.

## Quick Reference

| Goal | Approach | Reference |
|------|----------|-----------|
| Run the CLI from a checkout | `deno run ... src/cli.ts` | [CLI integration](./references/cli-integration.md) |
| Import the public API | `src/index.ts`; JSR only after publication | [Deno API](./references/typescript-api.md) |
| Generate multiple identities | Sequential `flash-keys --count`, 1–100 | [Key generation and batch limits](./references/parallel-jobs.md) |

## Integration Procedure

1. Confirm Deno 2.x is available; this source tree was validated with Deno 2.9.9.
   Use `src/cli.ts` from a local checkout. Do not assume 2.0.0 is published or
   use obsolete install scripts. For a library integration, import `src/index.ts`.
2. Choose the Deno API or a CLI subprocess. Non-Deno callers must launch Deno;
   direct Node.js library execution is not supported.
3. Grant read access to `wasm/gen`, key/input paths, and output directories
   inspected by the file helpers. Grant write access only to intended outputs.
   The parent needs subprocess permission if it is itself a Deno process.
4. Generate a paired identity, then authenticate its fingerprint through an
   independent trusted channel. Never use a fingerprint read from an untrusted
   bundle as the trust anchor.
5. Verify the bundle and pin before encryption. Check subprocess exit status or
   await the API promise before treating output as complete.

## CLI Quick Reference

Run these from the checkout. Create the input/output directories first; replace
the sample paths with the minimum paths needed by the integration.

```sh
deno run --allow-read=wasm/gen,./keys --allow-write=./keys src/cli.ts flash-keys --output ./keys

deno run --allow-read=wasm/gen,./keys src/cli.ts flash-keys verify \
  --input ./keys/identity.public.json \
  --trusted-fingerprint <64-hex-fingerprint>

deno run --allow-read=wasm/gen,./keys,./input,./output --allow-write=./output src/cli.ts encrypt \
  --input ./input/secret.bin --output ./output/secret.aegis \
  --recipient ./keys/identity.public.json \
  --trusted-fingerprint <64-hex-fingerprint>

deno run --allow-read=wasm/gen,./keys,./output --allow-write=./output src/cli.ts decrypt \
  --input ./output/secret.aegis --output ./output/secret.clear \
  --private-key ./keys/identity.kem.private \
  --expected-fingerprint <64-hex-fingerprint>
```

Key generation writes `identity.public.json`, `identity.kem.private`, and
`identity.sign.private`. Encryption writes one container, with no `.key`
sidecar. Optional flags are `--count` for generation, `--chunk-size` and
`--force` for encryption, and `--expected-fingerprint` and `--force` for
decryption. `help` and `version` print usage/version.

There is no file-signing CLI, WASM-status command, parallel-job command,
agent-pool API, or license-tier configuration. ML-DSA binds the identity's
public keys; it does not authenticate the sender of an encrypted file.

## Security Notes

- A self-signature proves internal consistency, not ownership or trust.
- Private keys are raw and unencrypted. On POSIX, key directories use `0700`
  and private-key files use `0600`; on Windows, review account access and ACLs.
- Outputs are not overwritten by default. File decryption commits a temporary
  output only after the full container, including its final frame, verifies.
- Stream decryption can emit valid earlier chunks before a later failure.
  Treat streamed plaintext as uncommitted until the operation completes.
- Byte-array plaintext is limited to 16 MiB; chunks are 1 KiB–4 MiB. Use the
  stream/file API for larger data and `maxInputBytes` to bound file input.
- Clear caller-owned secret buffers when done, but JavaScript/WASM erasure is
  best-effort, not guaranteed. Never put private keys in logs or agent prompts.
- The optional MCP server defaults to bytes mode and disables private-key and
  plaintext return. Read the README before enabling filesystem access or returns.
- Local tests are integration evidence only. Independent security review and
  remote CI remain outstanding; do not claim FIPS/NIST validation or certification.

## Algorithm Sizes (for validation)

| Algorithm | Public Key | Private Key | Signature | KEM Ciphertext | Shared Secret |
|-----------|-----------|-------------|-----------|----------------|---------------|
| ML-KEM-1024 | 1568 B | 3168 B | — | 1568 B | 32 B |
| ML-DSA-44   | 1312 B | 2560 B | 2420 B | — | — |
