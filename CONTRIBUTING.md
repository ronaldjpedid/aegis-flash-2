# Contributing

AEGIS Flash 2.x is Deno-only. Keep changes focused on the public encryption,
paired-identity, CLI, library, or MCP surfaces.

## Local checks

Use Deno 2.x and run:

```sh
deno task fmt:check
deno task lint
deno task check
deno task test
```

Tests exercise the bundled WebAssembly module and spawn the CLI, so the test
task includes read, write, and subprocess permissions. Do not use `--allow-all`
for runtime examples or MCP deployments.

## Security-sensitive changes

- Add regression tests for malformed inputs, cryptographic failures, limits, and
  cleanup paths.
- Keep public-identity verification separate from trust: require an
  independently pinned fingerprint where recipient trust is needed.
- Preserve authenticated final-frame checks and atomic file decryption.
- Do not claim guaranteed JavaScript/WASM memory erasure, FIPS validation, or
  unreviewed cryptographic properties.
- Never commit keys, plaintext, test fixtures containing secrets, or temporary
  output files.
- Changes to the PQClean WASM asset require exact upstream provenance, a
  reproducible build record, and complete third-party license review. See
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
