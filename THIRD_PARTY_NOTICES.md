# Third-party notices and release gate

## PQClean WebAssembly artifact — provenance review required

The runtime loads `wasm/gen/pqclean.wasm` and its `algorithms.json` manifest
through `src/vendor/pqclean/wasm/index.ts`. The shipped manifest and TypeScript
wrapper now expose only ML-KEM-1024 and ML-DSA-44, but the retained WASM binary
was built with additional algorithms. The repository does not retain the
complete source tree or a reproducible build recipe for this binary. The legacy
`sources.txt` recorded local absolute paths and has intentionally not been
included in the production snapshot.

There is a useful but insufficient historical lead: retained pre-production
commit `1e7a53d` last changed the WASM binary and recorded
`external/node-pqclean` as gitlink `432e39ed89c77f36498a712ae9454980cac1477f`.
Its source list names files beneath `external/node-pqclean/deps/PQClean`, but
that commit has no `.gitmodules` URL, the submodule checkout is absent locally,
and the gitlink does not resolve in the public `tniessen/node-pqclean`
repository. This pin cannot currently be used to reproduce or license-audit the
binary.

PQClean's current repository README explains that individual implementation
directories carry their own `LICENSE` files, common files may be public domain
or MIT, and other repository code is under CC0. The current upstream
`crypto_kem/ml-kem-1024/clean/LICENSE` and `crypto_sign/ml-dsa-44/clean/LICENSE`
files identify those clean implementations as public domain / CC0. These current
upstream files do **not** establish the license or source revision of every
implementation embedded in this older, unpinned WASM artifact.

Upstream references:

- [PQClean repository](https://github.com/PQClean/PQClean)
- [PQClean licensing notes](https://github.com/PQClean/PQClean#license)
- [ML-KEM-1024 clean implementation license](https://github.com/PQClean/PQClean/blob/master/crypto_kem/ml-kem-1024/clean/LICENSE)
- [ML-DSA-44 clean implementation license](https://github.com/PQClean/PQClean/blob/master/crypto_sign/ml-dsa-44/clean/LICENSE)

**Do not publish this WASM artifact yet.** Before public release, either (1)
rebuild a minimal artifact from a pinned, reviewed source revision and include
its source provenance, build instructions, and all applicable license notices,
or (2) map the existing binary to its exact source revision and audit every
included implementation's license. PQClean is archived; evaluate a maintained
implementation source as part of that review. The MIT license in `LICENSE`
covers AEGIS Flash application code, not third-party code or this unresolved
binary provenance.

## MCP dependencies

The MCP server imports the Model Context Protocol TypeScript server package and
Zod through Deno's npm compatibility layer. Versions are pinned in `deno.json`
and `deno.lock`; their package-level license metadata and notices remain with
those dependencies. If distributing a separately bundled executable, include the
corresponding dependency notices in that distribution.

## Standards references

ML-KEM and ML-DSA refer to NIST FIPS 203 and FIPS 204 algorithm specifications.
Referencing these standards does not imply NIST validation, certification, or
endorsement of this product.
