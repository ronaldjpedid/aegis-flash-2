# AEGIS Flash 2.0.0

Deno-native file encryption and paired post-quantum identities. The supported
identity suite is ML-KEM-1024 plus ML-DSA-44; payloads are encrypted with
HKDF-SHA-256 and AES-256-GCM in a versioned, chunk-authenticated container. The
same core is available as a Deno library, CLI, and optional Model Context
Protocol (MCP) server.

> **WASM provenance:** The previous untraceable PQClean binary has been replaced
> by a minimal artifact built from pinned ML-KEM/ML-DSA sources. Rebuild
> details, source commits, compiler version, artifact hash, and bundled upstream
> license files are documented in [wasm/BUILDING.md](wasm/BUILDING.md) and
> [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Requirements

- Deno 2.x. This source tree was validated with Deno 2.9.9.
- No Node.js runtime is used by the product.

## Why Deno

Deno provides one TypeScript runtime for the CLI, library, and MCP server
without requiring Node.js. Its permission model lets each process be granted
only the filesystem, environment, or network access it needs. The
TypeScript/JavaScript orchestration also runs with managed memory instead of
application-managed raw pointers, reducing exposure to common memory errors such
as use-after-free and invalid-pointer access.

This is a risk reduction, not an end-to-end memory-safety guarantee. The
ML-KEM/ML-DSA implementation is C compiled to WebAssembly: WebAssembly confines
linear memory, but does not prevent bugs within the module or cryptographic
logic flaws. Key handling and JavaScript/WebAssembly zeroization remain
best-effort, and the product has not had an independent security audit.

## Install and run

From a checkout, generate an identity. The public bundle can be shared; keep
both private-key files private.

```sh
deno run --allow-read=wasm/gen,./keys --allow-write=./keys src/cli.ts flash-keys --output ./keys
```

The output directory contains `identity.public.json`, `identity.kem.private`,
and `identity.sign.private`. On POSIX systems the directory is set to mode
`0700` and private-key files to `0600`. On Windows, use an account-protected
directory and review its ACLs; POSIX mode bits do not provide the same
protection there.

Authenticate the public bundle's SHA-256 fingerprint through an independent
trusted channel. A bundle's self-signature proves internal consistency, not who
owns the key.

```sh
deno run --allow-read=wasm/gen,./keys src/cli.ts flash-keys verify \
  --input ./keys/identity.public.json \
  --trusted-fingerprint <64-hex-fingerprint>
```

Encrypt and decrypt files (replace the permission paths with the minimum paths
your workflow needs, and create the input/output directories first). Output
directories need read access for metadata and overwrite checks as well as write
access. In unattended subprocesses, add Deno's `--no-prompt` flag so missing
permissions fail rather than waiting for terminal input.

```sh
deno run --allow-read=wasm/gen,./keys,./input,./output --allow-write=./output src/cli.ts encrypt \
  --input ./input/secret.bin \
  --output ./output/secret.aegis \
  --recipient ./keys/identity.public.json \
  --trusted-fingerprint <64-hex-fingerprint>

deno run --allow-read=wasm/gen,./keys,./output --allow-write=./output src/cli.ts decrypt \
  --input ./output/secret.aegis \
  --output ./output/secret.clear \
  --private-key ./keys/identity.kem.private \
  --expected-fingerprint <64-hex-fingerprint>
```

Outputs are not overwritten unless `--force` is provided. Decryption writes to a
mode-`0600` temporary file and commits it only after every frame and the
authenticated final marker have verified.

## Deno library

The package exports its TypeScript entry point from `src/index.ts`; after
publication, add it from JSR with `deno add jsr:@ronaldjpedid/aegis-flash`.
Until then, import the source entry point from a local checkout. Importing the
crypto module loads the WASM and algorithm manifest, so the executing Deno
process needs read permission for the published `wasm/gen` assets.

TypeScript declarations are supplied by the typed source files; a separate
generated declaration package is not required for Deno consumers. The public
types are re-exported from the package root and the `./types` subpath. After
JSR publication, consumers can import them from
`jsr:@ronaldjpedid/aegis-flash/types`.

```ts
import {
  assertTrustedFlashIdentity,
  decryptBytes,
  encryptBytes,
  readPublicIdentity,
} from "./src/index.ts";

const identity = await readPublicIdentity("./keys/identity.public.json");
const fingerprint = "<64-hex-fingerprint>";
await assertTrustedFlashIdentity(identity, fingerprint);

const plaintext = new TextEncoder().encode("confidential message");
const ciphertext = await encryptBytes(plaintext, identity, fingerprint);
const privateKey = await Deno.readFile("./keys/identity.kem.private");
try {
  const restored = await decryptBytes(ciphertext, privateKey, fingerprint);
  console.log(new TextDecoder().decode(restored));
  restored.fill(0);
} finally {
  privateKey.fill(0);
  plaintext.fill(0);
}
```

The byte-array helpers are limited to 16 MiB of plaintext. Use
`encryptStream`/`decryptStream` or `encryptFile`/`decryptFile` for larger data.
Stream decryption may emit earlier authenticated chunks before a later
truncation, final-frame, or trailing-data failure; treat streamed plaintext as
uncommitted until the promise completes. The file helper provides atomic output
handling for this reason. Clear caller-owned private-key buffers when finished;
JavaScript garbage collection and WASM do not provide a guarantee that every
copy is erased.

## CLI commands

- `flash-keys [--output DIR] [--count N]` — generate paired identities.
- `flash-keys verify --input IDENTITY.json --trusted-fingerprint SHA256` —
  verify the public bundle and pin.
- `encrypt --input FILE --output FILE --recipient IDENTITY.json --trusted-fingerprint SHA256 [--chunk-size BYTES] [--force]`
  — stream-encrypt a file.
- `decrypt --input FILE --output FILE --private-key KEYFILE [--expected-fingerprint SHA256] [--force]`
  — stream-decrypt a file.
- `version`, `help` — print version or usage.

The CLI refuses to overwrite by default. `--force` replaces an existing output
only after the new output has been fully written. Keep backups of private keys;
the raw key files are not encrypted with a passphrase.

## Container and cryptographic behavior

- Recipient key encapsulation: ML-KEM-1024.
- Identity binding: ML-DSA-44 self-signature over a canonical public bundle.
- Data encryption: AES-256-GCM with a 128-bit tag; per-file key derivation uses
  HKDF-SHA-256.
- The versioned container authenticates its header and each chunk, uses a nonce
  prefix plus monotonically increasing frame counter, and requires an
  authenticated final frame. It rejects malformed versions, truncated or
  reordered data, authentication failures, and trailing bytes.
- Chunk size is configurable from 1 KiB to 4 MiB. The byte-array API is capped
  at 16 MiB plaintext; the streaming file API can be bounded with
  `maxInputBytes`.

### Post-quantum scope

ML-KEM-1024 and ML-DSA-44 are post-quantum public-key algorithms standardized by
NIST in FIPS 203 and FIPS 204. They provide key encapsulation and identity
binding, respectively. AES-256-GCM and HKDF-SHA-256 are conventional symmetric
and hash-based cryptographic primitives, not post-quantum public-key algorithms;
AES-256 provides a larger key-search margin against known generic quantum search
attacks. This combination is not a guarantee that the complete product is
quantum-proof. The application does not implement a file-signing command; ML-DSA
is used to bind the identity's public keys, not to sign user files.

These algorithm names and software implementations do not mean AEGIS Flash is
FIPS 140 validated, independently certified, or immune to quantum or classical
attacks.

## MCP server

For agent-host setup and key-handling guidance, see [AGENTS.md](AGENTS.md).

The MCP server exposes identity generation and verification, encryption, and
decryption tools. It defaults to `bytes` mode, which has no filesystem tool
access. Filesystem modes are `allowlist` and explicitly opt-in `unrestricted`.

Start the stdio server from the checkout with `deno task mcp:stdio`. It is
intended to be launched by an MCP host. The task only grants WASM asset reads;
if file mode is enabled, also grant Deno read/write access to the exact allowed
directory in the task command. An application-level allowlist does not replace
Deno's OS permission boundary.

For local HTTP:

```sh
AEGIS_MCP_HOST=127.0.0.1 AEGIS_MCP_PORT=8000 deno task mcp:http
```

The HTTP task permits only `127.0.0.1:8000`. Change its Deno `--allow-net`
permission deliberately if using another bind address or port. Remote HTTP
requires a bearer token of at least 32 characters and an explicit host
allowlist; deploy behind TLS. Allowlisted origins are configurable. The included
HTTP task is intentionally loopback-only by default.

Private-key return and plaintext return to the MCP client are disabled by
default. Do not enable them unless the agent host, its logs, and its data
retention are trusted. To opt in, set `AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN=true`
or `AEGIS_MCP_ALLOW_PLAINTEXT_RETURN=true` respectively. The byte-array default
limit is 16 MiB; file mode defaults to a 1 GiB file limit, configurable up to 1
TiB with `AEGIS_MCP_MAX_FILE_BYTES`.

Other configuration variables: `AEGIS_MCP_FILESYSTEM_MODE`,
`AEGIS_MCP_ALLOWED_DIRS`, `AEGIS_MCP_MAX_BYTES`, `AEGIS_MCP_HOST`,
`AEGIS_MCP_PORT`, `AEGIS_MCP_TOKEN`, `AEGIS_MCP_ALLOWED_HOSTS`, and
`AEGIS_MCP_ALLOWED_ORIGINS`. Environment access is permission-scoped in the
supplied tasks.

## Development and validation

```sh
deno task wasm:build # requires Emscripten 3.1.74 and network access to pinned source tags
deno task fmt:check
deno task lint
deno task check
deno task test
deno task test:coverage
deno publish --dry-run --allow-dirty
git diff --check
```

The tests exercise cryptographic round trips, tampering and malformed
containers, file permissions and cleanup, MCP tool registration and policies,
and real CLI, loopback HTTP and stdio subprocess workflows. Test-only
environment permission is limited to the MCP configuration variables, and
network permission is limited to `127.0.0.1`; product runtime tasks are
unchanged. Subprocesses use scoped permissions and `--no-prompt`.

`deno task test:coverage` starts from fresh profiles and produces
application-only LCOV/HTML and module-inventory summaries under `coverage/`.
Vendored code and test helpers are excluded. Modules with no coverage record are
explicit gaps and fail the CI gate instead of silently disappearing from the
metric. See [CONTRIBUTING.md](CONTRIBUTING.md) for thresholds, report tasks and
test isolation.

The publish dry-run validates packaging without publishing. Passing local checks
is integration evidence, not independent cryptographic review. Remote CI and
external security review remain outstanding release gates. Review the exact
worktree before staging; do not commit, push, or publish without explicit
authorization.

## Security limitations

- A recipient fingerprint must be authenticated out of band. Do not trust an
  identity merely because its self-signature verifies.
- Never commit private-key files or put them in agent prompts, logs, or
  untrusted MCP responses.
- JavaScript and WebAssembly zeroization is best-effort. It cannot erase copies
  retained by the runtime, operating system, swap, crash dumps, or hardware.
- Use narrow Deno permissions. Do not use `--allow-all` for untrusted files or
  MCP clients.
- This project has not undergone an independent security audit. See
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party source,
  licensing, and validation details.

## License

AEGIS Flash application source is released under the MIT License. See
[LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for
third-party components and release conditions.
