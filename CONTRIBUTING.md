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

## Automated tests and coverage

Run `deno task test` for the complete suite, or `deno task test:coverage` to run
it with fresh coverage data (`--clean`) and enforce the coverage gate.
`deno task coverage:report` regenerates LCOV, HTML and an inventory summary from
the latest profiles; `deno task coverage:check` checks that summary again.
Reports are written to the ignored `coverage/` directory: `lcov.info`,
`html/index.html`, `summary.md` and `summary.json`.

The application metric includes every non-vendored `src/**/*.ts` module, not
tests, helpers, vendored code or the reporting script. The summary explicitly
marks modules with no execution records as gaps and fails the gate for them. It
does not fabricate executable line/branch/function counts for missing modules.
Percentages use summed covered/total counts, not averages of module percentages.
CI requires records for all modules and at least 90% lines, 85% branches and 90%
functions; it uploads reports and adds the inventory summary to the job summary.
These floors guard regressions, not security certification.

Test permissions are deliberately separate from product runtime permissions:

- Only the eleven `AEGIS_MCP_*` variables read by the configuration parser are
  granted with `--allow-env`. Tests restore any previous values and test denied
  permissions explicitly; never print their values.
- `--allow-net=127.0.0.1` allows the transport smoke test to reserve an
  ephemeral loopback port and contact its child server. That child has network
  access only to its selected `127.0.0.1:PORT`. No test makes external network
  requests; synthetic HTTP handler tests need no sockets, and stdio needs no
  network.
- Subprocesses use `--no-prompt`, scoped WASM/input/output permissions and
  bounded lifetimes. Temporary directories, streams and transports are closed in
  `finally` blocks. Fault-injection tests restore mocked I/O boundaries.

Prefer observable RPC results, rejected inputs, unchanged existing outputs, and
cleanup checks over trivial assertions. Never weaken protocol validation, atomic
output handling, fingerprint trust or return-policy gates for coverage.

## Release review

The publish dry-run must include the WASM, provenance, algorithm manifest, and
all six third-party license files listed in the provenance. It does not publish
the package. Review the exact diff and untracked files rather than using blanket
staging. Passing local checks does not replace remote CI or independent
cryptographic/security review, both of which remain outstanding. Do not commit,
push, or publish without explicit authorization.

See [release readiness and residual risks](docs/release-readiness.md) for the
controlled-beta restrictions, expiry/owner approval, exact-revision CI
checklist, HTTP ingress requirements and independent-review request. These are
explicit release gates, not a claim that the external approvals have already
occurred.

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
