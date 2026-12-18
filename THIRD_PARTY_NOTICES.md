# Third-party notices

## Cryptographic WebAssembly module

The runtime loads `wasm/gen/aegis-pqc.wasm` and `algorithms.json` through the
TypeScript compatibility wrapper. The former untraceable PQClean binary has
been removed. The current module contains only the portable C implementations
of ML-KEM-1024 and ML-DSA-44, the small AEGIS Flash ABI shim, and the selected
Emscripten support runtime described below. Its exported operation names are
AEGIS-specific and do not imply any additional source provenance.

### Source and build provenance

- ML-KEM: [pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native),
  tag `v2.1.0`, commit
  `4d69d6b0358e678e3a694ea1bb8404a41770f68e`.
- ML-DSA: [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native),
  tag `v2.1.0`, commit
  `c9999d77599a9f0f0281ad745ad59a83f177b22c`.
- Compiler: Emscripten 3.1.74, build
  `1092ec30a3fb1d46b1782ff1b4db5094d3d06ae5`.
- Build recipe: [wasm/BUILDING.md](wasm/BUILDING.md) and
  [wasm/build.sh](wasm/build.sh). The script checks exact source commits and
  compiler version, selects the C backends and parameter sets, records build
  settings and the artifact SHA-256 in `wasm/gen/build-provenance.json`, and
  copies upstream license inventories beside the binary.
- Entropy: the module imports `aegis_randombytes`; the runtime fulfills it with
  Web Crypto `crypto.getRandomValues`. No test RNG is linked into the module.

The former historical artifact used a gitlink with no recorded repository URL
and no available source checkout. It is not included in the replacement module
or distributed package.

### License notices

The compiled library C/header files in each pinned upstream source tree carry
the per-file SPDX choice `Apache-2.0 OR ISC OR MIT`. AEGIS Flash selects the MIT
option for those library files. The full upstream `LICENSE` files are included
in `wasm/gen/third-party-licenses/` and in the published package. Test-only RNG
code, benchmark code, examples, proofs, documentation, and native platform
backends are not compiled into this artifact. The upstream notices do not
replace the MIT license for AEGIS Flash application code.

### Linked Emscripten support runtime licenses

The Emscripten 3.1.74 linker trace was inspected and is recorded as the exact
`linked_runtime_objects` list in `wasm/gen/build-provenance.json`. The build
rejects a changed archive-member set until it is reviewed. It links members
from `libstandalonewasm-nocatch-memgrow.a`, `libc.a`, `libcompiler_rt.a`, and
`libdlmalloc.a`; it does not link a C++ runtime, mimalloc, or Node.js runtime.

- Emscripten standalone/runtime and support objects are covered by the
  upstream MIT and University of Illinois/NCSA license options. The complete
  Emscripten notice is included as
  `wasm/gen/third-party-licenses/emscripten-LICENSE.txt`.
- The selected libc members include musl code and Emscripten-specific support.
  The full musl copyright/license inventory, including its compatible
  third-party notices, is included as
  `wasm/gen/third-party-licenses/musl-COPYRIGHT.txt`.
- `libdlmalloc.a(dlmalloc.o)` contains Doug Lea's dlmalloc 2.8.6 allocator,
  whose source declares a public-domain dedication referencing CC0 1.0. The
  linked `sbrk.o` support member is covered by the Emscripten notice. The
  attribution and source reference are included as
  `wasm/gen/third-party-licenses/dlmalloc-PUBLIC-DOMAIN.txt`.
- `libcompiler_rt.a(stack_ops.o)` is from LLVM compiler-rt. Its full bundled
  license and exception text is included as
  `wasm/gen/third-party-licenses/compiler-rt-LICENSE.TXT`.

The build copies these notices from the exact selected SDK installation and
publishes them beside the module. The Emscripten notice also mentions Node.js
source used by Emscripten's compiler tooling; that mention is retained as part
of the upstream notice, but no Node.js runtime object is linked into this WASM
module.

### Validation and limitations

The pinned upstream C-backend KAT checks for ML-KEM-1024 and ML-DSA-44 passed
against each project's `META.yml` transcript hashes. Product tests exercise
key generation, encapsulation/decapsulation, signing/verification, and
end-to-end container operations against the generated WASM. A separate test
checks the module's host imports, required exports, and artifact hash. CI
rebuilds the module before running the suite. These checks do not constitute
independent cryptographic review, FIPS 140 validation, NIST algorithm
validation of this product, or an audit of every compiler transformation.

The selected upstream implementations do not claim Emscripten-specific support;
this build is validated by the pinned toolchain build and the project's Deno
runtime tests. Review [wasm/BUILDING.md](wasm/BUILDING.md) before changing any
source pin, compiler setting, entropy bridge, or exported ABI.

## MCP dependencies

The MCP server imports the Model Context Protocol TypeScript server package and
Zod through Deno's npm compatibility layer. Versions are pinned in `deno.json`
and `deno.lock`; their package-level license metadata and notices remain with
those dependencies. If distributing a separately bundled executable, include
the corresponding dependency notices in that distribution.

## Standards references

ML-KEM and ML-DSA refer to NIST FIPS 203 and FIPS 204 algorithm specifications.
Referencing these standards does not imply NIST validation, certification, or
endorsement of this product.
