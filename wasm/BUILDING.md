# Building the cryptographic WASM module

The checked-in `gen/aegis-pqc.wasm` is built from only the portable C backends
for ML-KEM-1024 and ML-DSA-44. The narrow C shim in `src/pq_native_shim.c`
exposes the compatibility ABI consumed by the Deno wrapper. The only
cryptographic entropy source is Deno Web Crypto through the imported
`aegis_randombytes` callback; no test RNG is linked.

## Pinned inputs

- `pq-code-package/mlkem-native` tag `v2.1.0`, commit
  `4d69d6b0358e678e3a694ea1bb8404a41770f68e`.
- `pq-code-package/mldsa-native` tag `v2.1.0`, commit
  `c9999d77599a9f0f0281ad745ad59a83f177b22c`.
- Emscripten SDK `3.1.74` (build `1092ec30a3fb1d46b1782ff1b4db5094d3d06ae5`).
- The `emsdk` installer repository is pinned to commit
  `7f4280111b8477703938110161e480c85229f710` in CI and recorded in generated
  provenance metadata.

The build script verifies the resolved source commits and rejects any Emscripten
version other than 3.1.74. It records the output SHA-256, source pins, and
linker-selected sysroot archive members in `gen/build-provenance.json`. The
script rejects changes to the reviewed runtime archive-member set. It copies
the PQ library licenses and the Emscripten, musl, and compiler-rt notices from
the selected SDK into `gen/third-party-licenses/`, normalizing trailing
whitespace only; the dlmalloc public-domain notice is checked in there as well.
These files are included in the published package. The compiler arguments are
maintained in `build.sh` and recorded in the provenance file.

## Rebuild

Install and activate Emscripten 3.1.74 with the official `emsdk` project, make
sure `emcc` is on `PATH`, then run:

```sh
bash wasm/build.sh
```

The build downloads the two pinned source tags into a temporary directory,
verifies each commit, compiles the single-compilation-unit C sources, captures
and verifies the exact linked runtime archive members, and replaces the
runtime artifact only after validating the WebAssembly magic.

## Validation and scope

`deno task test` runs the application round-trip/regression suite, asserts the
WASM host imports and required exports, and checks the provenance hash. CI also
rebuilds the artifact using the pinned Emscripten version before running those
tests. This is a reproducible source-and-tool-version build recipe, not a claim
of bit-for-bit reproducibility across every host environment.

The upstream projects report their own KAT, ACVP, and Wycheproof test coverage;
those claims do not certify this combined WASM artifact. AEGIS Flash is not
NIST-validated or FIPS 140 validated. Review the license files shipped beside
the module and the third-party validation limitations in
`THIRD_PARTY_NOTICES.md` before publication.
