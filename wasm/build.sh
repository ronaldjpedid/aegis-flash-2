#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-pqc-build.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

MLKEM_REPO="https://github.com/pq-code-package/mlkem-native.git"
MLKEM_TAG="v2.1.0"
MLKEM_COMMIT="4d69d6b0358e678e3a694ea1bb8404a41770f68e"
MLDSA_REPO="https://github.com/pq-code-package/mldsa-native.git"
MLDSA_TAG="v2.1.0"
MLDSA_COMMIT="c9999d77599a9f0f0281ad745ad59a83f177b22c"
EMSCRIPTEN_VERSION="3.1.74"
EMSDK_COMMIT="7f4280111b8477703938110161e480c85229f710"

if ! command -v emcc >/dev/null 2>&1; then
  echo "emcc is required; install the pinned Emscripten ${EMSCRIPTEN_VERSION} SDK." >&2
  exit 1
fi
EMCC_VERSION="$(emcc --version | sed -n '1p')"
if [[ "$EMCC_VERSION" != *"${EMSCRIPTEN_VERSION}"* ]]; then
  echo "Expected Emscripten ${EMSCRIPTEN_VERSION}; found: ${EMCC_VERSION}" >&2
  exit 1
fi
EMSCRIPTEN_DIR="$(cd "$(dirname "$(command -v emcc)")" && pwd)"

clone_pinned() {
  local repo="$1"
  local tag="$2"
  local commit="$3"
  local target="$4"
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" "$repo" "$target"
  local actual
  actual="$(git -C "$target" rev-parse HEAD)"
  if [[ "$actual" != "$commit" ]]; then
    echo "Pinned source mismatch for $repo: expected $commit, got $actual" >&2
    exit 1
  fi
}

clone_pinned "$MLKEM_REPO" "$MLKEM_TAG" "$MLKEM_COMMIT" "$BUILD_DIR/mlkem-native"
clone_pinned "$MLDSA_REPO" "$MLDSA_TAG" "$MLDSA_COMMIT" "$BUILD_DIR/mldsa-native"

OUTPUT_DIR="$ROOT_DIR/wasm/gen"
mkdir -p "$OUTPUT_DIR/third-party-licenses"
OUTPUT_WASM="$BUILD_DIR/aegis-pqc.wasm"
LINK_TRACE="$BUILD_DIR/link-trace.txt"
EXPORTED_FUNCTIONS='["_malloc","_free","_aegis_mlkem1024_keypair","_aegis_mlkem1024_encapsulate","_aegis_mlkem1024_decapsulate","_aegis_mldsa44_keypair","_aegis_mldsa44_sign","_aegis_mldsa44_verify"]'

if ! emcc \
  -O2 \
  -std=c99 \
  -ffunction-sections \
  -fdata-sections \
  -DMLK_CONFIG_PARAMETER_SET=1024 \
  -DMLD_CONFIG_PARAMETER_SET=44 \
  -I"$BUILD_DIR/mlkem-native/mlkem" \
  -I"$BUILD_DIR/mldsa-native/mldsa" \
  "$BUILD_DIR/mlkem-native/mlkem/mlkem_native.c" \
  "$BUILD_DIR/mldsa-native/mldsa/mldsa_native.c" \
  "$ROOT_DIR/wasm/src/pq_native_shim.c" \
  -Wl,--no-entry \
  -Wl,--gc-sections \
  -Wl,--trace \
  -sSTANDALONE_WASM=1 \
  -sFILESYSTEM=0 \
  -sALLOW_MEMORY_GROWTH=1 \
  -sINITIAL_MEMORY=16777216 \
  -sMAXIMUM_MEMORY=268435456 \
  -sSTACK_SIZE=1048576 \
  -sEXPORTED_FUNCTIONS="$EXPORTED_FUNCTIONS" \
  -o "$OUTPUT_WASM" >"$LINK_TRACE" 2>&1; then
  cat "$LINK_TRACE" >&2
  exit 1
fi

# Record the actual Emscripten sysroot archive members selected by this link.
mapfile -t LINKED_RUNTIME_OBJECTS < <(
  {
    grep -oE 'lib[^/[:space:]]+\.a\([^)]*\.o\)' "$LINK_TRACE"
    grep -oE '/crt1\.o$' "$LINK_TRACE" | sed 's#^.*/##'
  } | LC_ALL=C sort -u
)
EXPECTED_RUNTIME_OBJECTS=(
  'crt1.o'
  'libc.a(_Exit.o)'
  'libc.a(__errno_location.o)'
  'libc.a(abort.o)'
  'libc.a(clock_gettime.o)'
  'libc.a(emscripten_get_heap_size.o)'
  'libc.a(stpncpy.o)'
  'libc.a(strcmp.o)'
  'libc.a(strdup.o)'
  'libc.a(strlen.o)'
  'libc.a(strncpy.o)'
  'libc.a(wasi-helpers.o)'
  'libcompiler_rt.a(stack_ops.o)'
  'libdlmalloc.a(dlmalloc.o)'
  'libdlmalloc.a(sbrk.o)'
  'libstandalonewasm-nocatch-memgrow.a(__main_void.o)'
  'libstandalonewasm-nocatch-memgrow.a(emscripten_memcpy.o)'
  'libstandalonewasm-nocatch-memgrow.a(emscripten_memset.o)'
  'libstandalonewasm-nocatch-memgrow.a(exit.o)'
  'libstandalonewasm-nocatch-memgrow.a(standalone.o)'
)
if ! diff -u \
  <(printf '%s\n' "${EXPECTED_RUNTIME_OBJECTS[@]}") \
  <(printf '%s\n' "${LINKED_RUNTIME_OBJECTS[@]}"); then
  echo "The linked Emscripten runtime objects differ from the reviewed set." >&2
  exit 1
fi

for license_file in \
  "$EMSCRIPTEN_DIR/LICENSE" \
  "$EMSCRIPTEN_DIR/system/lib/libc/musl/COPYRIGHT" \
  "$EMSCRIPTEN_DIR/system/lib/compiler-rt/LICENSE.TXT"; do
  if [[ ! -s "$license_file" ]]; then
    echo "Required Emscripten runtime license file is missing: $license_file" >&2
    exit 1
  fi
done

# Preserve both upstream license inventories alongside the generated binary.
cp "$BUILD_DIR/mlkem-native/LICENSE" \
  "$OUTPUT_DIR/third-party-licenses/mlkem-native-LICENSE.txt"
cp "$BUILD_DIR/mldsa-native/LICENSE" \
  "$OUTPUT_DIR/third-party-licenses/mldsa-native-LICENSE.txt"
cp "$EMSCRIPTEN_DIR/LICENSE" \
  "$OUTPUT_DIR/third-party-licenses/emscripten-LICENSE.txt"
cp "$EMSCRIPTEN_DIR/system/lib/libc/musl/COPYRIGHT" \
  "$OUTPUT_DIR/third-party-licenses/musl-COPYRIGHT.txt"
cp "$EMSCRIPTEN_DIR/system/lib/compiler-rt/LICENSE.TXT" \
  "$OUTPUT_DIR/third-party-licenses/compiler-rt-LICENSE.TXT"

# Keep copied upstream notices text-identical apart from harmless whitespace.
normalize_notice() {
  local notice_path="$1"
  local normalized_path="$BUILD_DIR/normalized-notice.txt"
  awk '
    {
      sub(/[ \t]+$/, "")
      lines[NR] = $0
      if ($0 !~ /^[[:space:]]*$/) last = NR
    }
    END {
      for (line = 1; line <= last; line++) print lines[line]
    }
  ' "$notice_path" > "$normalized_path"
  mv "$normalized_path" "$notice_path"
}
for notice_path in "$OUTPUT_DIR"/third-party-licenses/*; do
  normalize_notice "$notice_path"
done

# Verify the generated module is a non-empty WebAssembly binary before replacing
# the existing runtime artifact. The host-import/export checks run in Deno tests.
if [[ ! -s "$OUTPUT_WASM" ]] || [[ "$(od -An -tx1 -N4 "$OUTPUT_WASM" | tr -d ' \n')" != "0061736d" ]]; then
  echo "The Emscripten output is not a valid WebAssembly module." >&2
  exit 1
fi
install -m 0644 "$OUTPUT_WASM" "$OUTPUT_DIR/aegis-pqc.wasm"
rm -f "$OUTPUT_DIR/pqclean.wasm"

WASM_SHA256="$(sha256sum "$OUTPUT_DIR/aegis-pqc.wasm" | cut -d ' ' -f 1)"
cat > "$OUTPUT_DIR/build-provenance.json" <<EOF
{
  "artifact": "aegis-pqc.wasm",
  "sha256": "$WASM_SHA256",
  "compiler": "$EMCC_VERSION",
  "toolchain_bootstrap": {
    "repository": "https://github.com/emscripten-core/emsdk.git",
    "commit": "$EMSDK_COMMIT"
  },
  "source": {
    "mlkem-native": {
      "repository": "$MLKEM_REPO",
      "tag": "$MLKEM_TAG",
      "commit": "$MLKEM_COMMIT"
    },
    "mldsa-native": {
      "repository": "$MLDSA_REPO",
      "tag": "$MLDSA_TAG",
      "commit": "$MLDSA_COMMIT"
    }
  },
  "parameters": ["ML-KEM-1024", "ML-DSA-44"],
  "compiler_flags": [
    "-O2",
    "-std=c99",
    "-ffunction-sections",
    "-fdata-sections",
    "-DMLK_CONFIG_PARAMETER_SET=1024",
    "-DMLD_CONFIG_PARAMETER_SET=44",
    "-Wl,--no-entry",
    "-Wl,--gc-sections",
    "-Wl,--trace",
    "-sSTANDALONE_WASM=1",
    "-sFILESYSTEM=0",
    "-sALLOW_MEMORY_GROWTH=1",
    "-sINITIAL_MEMORY=16777216",
    "-sMAXIMUM_MEMORY=268435456",
    "-sSTACK_SIZE=1048576",
    "-sEXPORTED_FUNCTIONS=<exported_symbols>"
  ],
  "exported_symbols": [
    "malloc",
    "free",
    "aegis_mlkem1024_keypair",
    "aegis_mlkem1024_encapsulate",
    "aegis_mlkem1024_decapsulate",
    "aegis_mldsa44_keypair",
    "aegis_mldsa44_sign",
    "aegis_mldsa44_verify"
  ],
  "translation_units": [
    "mlkem-native/mlkem/mlkem_native.c",
    "mldsa-native/mldsa/mldsa_native.c",
    "wasm/src/pq_native_shim.c"
  ],
  "linked_runtime_objects": [
$(printf '    "%s",\n' "${LINKED_RUNTIME_OBJECTS[@]}" | sed '$s/,$//')
  ],
  "runtime_license_components": {
    "emscripten": "Emscripten standalone runtime and support objects; see emscripten-LICENSE.txt",
    "musl": "Selected musl libc members; see musl-COPYRIGHT.txt",
    "dlmalloc": "Doug Lea dlmalloc 2.8.6 public-domain dedication (CC0 1.0); see dlmalloc-PUBLIC-DOMAIN.txt",
    "compiler-rt": "LLVM compiler-rt stack operations; see compiler-rt-LICENSE.TXT"
  },
  "third_party_licenses": [
    "third-party-licenses/mlkem-native-LICENSE.txt",
    "third-party-licenses/mldsa-native-LICENSE.txt",
    "third-party-licenses/emscripten-LICENSE.txt",
    "third-party-licenses/musl-COPYRIGHT.txt",
    "third-party-licenses/compiler-rt-LICENSE.TXT",
    "third-party-licenses/dlmalloc-PUBLIC-DOMAIN.txt"
  ],
  "build_script": "wasm/build.sh"
}
EOF

printf 'Built %s (%s bytes, sha256 %s)\n' \
  "$OUTPUT_DIR/aegis-pqc.wasm" \
  "$(wc -c < "$OUTPUT_DIR/aegis-pqc.wasm" | tr -d ' ')" \
  "$WASM_SHA256"
