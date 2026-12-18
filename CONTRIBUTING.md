# Contributing

AEGIS Flash 2.x is Deno-only. Keep changes focused on the public encryption,
paired-identity, CLI, library, or MCP surfaces.

## Local checks

Use Deno 2.x (validated with 2.9.9) and Emscripten 3.1.74 as described in
[wasm/BUILDING.md](wasm/BUILDING.md), then run:

```sh
deno task wasm:build
deno task fmt:check
deno task lint
deno task check
deno task test
deno publish --dry-run --allow-dirty
git diff --check
```

Tests exercise the bundled WebAssembly module and spawn the CLI, so the test
task includes read, write, and subprocess permissions. Do not use `--allow-all`
for runtime examples or MCP deployments.

The publish dry-run must include the WASM, provenance, algorithm manifest, and
all six third-party license files listed in the provenance. It does not publish
the package. Review the exact diff and untracked files rather than using blanket
staging. Passing local checks does not replace remote CI or independent
cryptographic/security review, both of which remain outstanding. Do not commit,
push, or publish without explicit authorization.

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
- Changes to the cryptographic WASM asset must use the pinned sources and
  Emscripten version in [wasm/BUILDING.md](wasm/BUILDING.md), update the
  generated provenance and license files, and pass the WASM ABI and crypto
  regression tests. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
