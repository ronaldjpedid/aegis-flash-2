import { assert, assertEquals } from "./helpers.ts";

const wasmUrl = new URL("../wasm/gen/aegis-pqc.wasm", import.meta.url);
const provenanceUrl = new URL(
  "../wasm/gen/build-provenance.json",
  import.meta.url,
);

Deno.test("WASM artifact has the reviewed host ABI and crypto exports", async () => {
  const wasmBytes = await Deno.readFile(wasmUrl);
  const wasmModule = await WebAssembly.compile(wasmBytes);
  const actualImports = WebAssembly.Module.imports(wasmModule)
    .map(({ module, name, kind }) => `${module}.${name}:${kind}`)
    .sort();
  assertEquals(
    actualImports.join(","),
    "env.aegis_randombytes:function,env.emscripten_notify_memory_growth:function",
    "Unexpected WASM host imports",
  );

  const exportNames = new Set(
    WebAssembly.Module.exports(wasmModule).map(({ name }) => name),
  );
  for (
    const requiredName of [
      "memory",
      "malloc",
      "free",
      "aegis_mlkem1024_keypair",
      "aegis_mlkem1024_encapsulate",
      "aegis_mlkem1024_decapsulate",
      "aegis_mldsa44_keypair",
      "aegis_mldsa44_sign",
      "aegis_mldsa44_verify",
    ]
  ) {
    assert(
      exportNames.has(requiredName),
      `WASM export missing: ${requiredName}`,
    );
  }
});

Deno.test("WASM build provenance pins source and matches the artifact hash", async () => {
  const wasmBytes = await Deno.readFile(wasmUrl);
  const provenance = JSON.parse(await Deno.readTextFile(provenanceUrl)) as {
    artifact: string;
    sha256: string;
    compiler: string;
    source: {
      "mlkem-native": { commit: string };
      "mldsa-native": { commit: string };
    };
    linked_runtime_objects: string[];
    third_party_licenses: string[];
  };
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", wasmBytes),
  );
  const actualSha256 = Array.from(
    digest,
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");

  assertEquals(provenance.artifact, "aegis-pqc.wasm");
  assert(
    provenance.compiler.includes("3.1.74"),
    "Emscripten compiler version is not pinned",
  );
  assertEquals(
    provenance.source["mlkem-native"].commit,
    "4d69d6b0358e678e3a694ea1bb8404a41770f68e",
  );
  assertEquals(
    provenance.source["mldsa-native"].commit,
    "c9999d77599a9f0f0281ad745ad59a83f177b22c",
  );
  assertEquals(
    provenance.linked_runtime_objects.join(","),
    [
      "crt1.o",
      "libc.a(_Exit.o)",
      "libc.a(__errno_location.o)",
      "libc.a(abort.o)",
      "libc.a(clock_gettime.o)",
      "libc.a(emscripten_get_heap_size.o)",
      "libc.a(stpncpy.o)",
      "libc.a(strcmp.o)",
      "libc.a(strdup.o)",
      "libc.a(strlen.o)",
      "libc.a(strncpy.o)",
      "libc.a(wasi-helpers.o)",
      "libcompiler_rt.a(stack_ops.o)",
      "libdlmalloc.a(dlmalloc.o)",
      "libdlmalloc.a(sbrk.o)",
      "libstandalonewasm-nocatch-memgrow.a(__main_void.o)",
      "libstandalonewasm-nocatch-memgrow.a(emscripten_memcpy.o)",
      "libstandalonewasm-nocatch-memgrow.a(emscripten_memset.o)",
      "libstandalonewasm-nocatch-memgrow.a(exit.o)",
      "libstandalonewasm-nocatch-memgrow.a(standalone.o)",
    ].join(","),
  );
  assertEquals(provenance.third_party_licenses.length, 6);
  for (const licensePath of provenance.third_party_licenses) {
    const licenseUrl = new URL(`../wasm/gen/${licensePath}`, import.meta.url);
    assert((await Deno.stat(licenseUrl)).isFile, `Missing ${licensePath}`);
  }
  assertEquals(provenance.sha256, actualSha256);
});
