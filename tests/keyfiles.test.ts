import { generateFlashIdentity, verifyFlashIdentity } from "../src/identity.ts";
import {
  readPrivateKey,
  readPublicIdentity,
  saveFlashIdentity,
} from "../src/keyfiles.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
} from "./helpers.ts";

async function entryNames(directory: string): Promise<string[]> {
  const names: string[] = [];
  for await (const entry of Deno.readDir(directory)) names.push(entry.name);
  return names.sort();
}

Deno.test("keyfile readers round-trip saved material and reject invalid JSON and key lengths", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-keyfiles-read-" });
  let material: Awaited<ReturnType<typeof generateFlashIdentity>> | undefined;
  try {
    material = await generateFlashIdentity();
    const saved = await saveFlashIdentity(
      `${directory}/nested/keys/`,
      material,
    );
    assertEquals(
      saved.publicIdentityPath,
      `${directory}/nested/keys/identity.public.json`,
    );
    const identity = await verifyFlashIdentity(
      await readPublicIdentity(saved.publicIdentityPath),
    );
    assertEquals(
      JSON.stringify(identity),
      JSON.stringify(material.publicIdentity),
    );
    for (
      const key of [
        {
          name: "ML-KEM",
          path: saved.kemPrivateKeyPath,
          bytes: material.kemPrivateKey,
        },
        {
          name: "ML-DSA",
          path: saved.signingPrivateKeyPath,
          bytes: material.signingPrivateKey,
        },
      ]
    ) {
      await t.step(`${key.name} exact key length`, async () => {
        const actual = await readPrivateKey(key.path, key.bytes.length);
        try {
          assertBytesEqual(actual, key.bytes);
        } finally {
          actual.fill(0);
        }
      });
      for (const length of [0, key.bytes.length - 1, key.bytes.length + 1]) {
        await t.step(`${key.name} rejects ${length} bytes`, async () => {
          const path = `${directory}/invalid.private`;
          const bytes = new Uint8Array(length).fill(0xa5);
          try {
            await Deno.writeFile(path, bytes);
            const error = await assertRejects(
              () => readPrivateKey(path, key.bytes.length),
              `Private key file must contain exactly ${key.bytes.length} bytes`,
            );
            assert(
              error instanceof TypeError,
              "Wrong-length key was not a type error",
            );
            const onDisk = await Deno.readFile(path);
            try {
              assertBytesEqual(
                onDisk,
                bytes,
                "Rejected read modified the key file",
              );
            } finally {
              onDisk.fill(0);
            }
          } finally {
            bytes.fill(0);
          }
        });
      }
    }
    for (const text of ["", '{"format":', "not JSON"]) {
      await t.step(`invalid JSON ${JSON.stringify(text)}`, async () => {
        const path = `${directory}/invalid.json`;
        await Deno.writeTextFile(path, text);
        const error = await assertRejects(
          () => readPublicIdentity(path),
          `Public identity file is not valid JSON: ${path}`,
        );
        assert(
          error instanceof TypeError,
          "Invalid JSON did not produce a type error",
        );
        assertEquals(await Deno.readTextFile(path), text);
      });
    }
  } finally {
    material?.kemPrivateKey.fill(0);
    material?.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("key saving rejects invalid output directories without changing existing files", async (t) => {
  const directory = await Deno.makeTempDir({
    prefix: "aegis-keyfiles-directory-",
  });
  let material: Awaited<ReturnType<typeof generateFlashIdentity>> | undefined;
  try {
    material = await generateFlashIdentity();
    const marker = `${directory}/regular-file`;
    const contents = "preserve this file";
    await Deno.writeTextFile(marker, contents);
    for (
      const testCase of [
        {
          name: "empty directory",
          output: "",
          type: TypeError,
          message: "Output directory is required",
        },
        {
          name: "regular file",
          output: marker,
          type: Deno.errors.AlreadyExists,
        },
        {
          name: "regular-file ancestor",
          output: `${marker}/keys`,
          type: Deno.errors.NotADirectory,
        },
      ]
    ) {
      await t.step(testCase.name, async () => {
        const error = await assertRejects(
          () => saveFlashIdentity(testCase.output, material!),
          testCase.message,
        );
        assert(
          error instanceof testCase.type,
          `Unexpected directory failure: ${error}`,
        );
        assertEquals(await Deno.readTextFile(marker), contents);
        assertEquals((await entryNames(directory)).join(","), "regular-file");
      });
    }
  } finally {
    material?.kemPrivateKey.fill(0);
    material?.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("key saving refuses every occupied key path, including directories and dangling links", async (t) => {
  const directory = await Deno.makeTempDir({
    prefix: "aegis-keyfiles-existing-",
  });
  let material: Awaited<ReturnType<typeof generateFlashIdentity>> | undefined;
  try {
    material = await generateFlashIdentity();
    for (
      const testCase of [
        { name: "identity.public.json", kind: "symlink" },
        { name: "identity.kem.private", kind: "file" },
        { name: "identity.sign.private", kind: "directory" },
      ]
    ) {
      await t.step(`${testCase.kind} at ${testCase.name}`, async () => {
        const output = `${directory}/${testCase.kind}`;
        await Deno.mkdir(output);
        const path = `${output}/${testCase.name}`;
        if (testCase.kind === "symlink") {
          await Deno.symlink(`${output}/missing-target`, path);
        } else if (testCase.kind === "directory") await Deno.mkdir(path);
        else await Deno.writeTextFile(path, "existing key marker");
        await assertRejects(
          () => saveFlashIdentity(output, material!),
          `Refusing to overwrite existing key file: ${path}`,
        );
        assertEquals(
          (await entryNames(output)).join(","),
          testCase.name,
          "Refusal created another key or temporary file",
        );
        if (testCase.kind === "symlink") {
          assertEquals(await Deno.readLink(path), `${output}/missing-target`);
          assert(
            (await Deno.lstat(path)).isSymlink,
            "Refusal replaced the dangling link",
          );
        } else if (testCase.kind === "directory") {
          assert(
            (await Deno.stat(path)).isDirectory,
            "Refusal replaced the directory",
          );
        } else {
          assertEquals(
            await Deno.readTextFile(path),
            "existing key marker",
          );
        }
      });
    }
  } finally {
    material?.kemPrivateKey.fill(0);
    material?.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("key saving handles short writes and rolls back partial writes and commits", async (t) => {
  const directory = await Deno.makeTempDir({
    prefix: "aegis-keyfiles-rollback-",
  });
  let material: Awaited<ReturnType<typeof generateFlashIdentity>> | undefined;
  const originals: Uint8Array[] = [];
  try {
    material = await generateFlashIdentity();
    originals.push(
      material.kemPrivateKey.slice(),
      material.signingPrivateKey.slice(),
    );
    for (
      const scenario of [
        "short writes",
        "zero write",
        "write error",
        "sync error",
        "third open error",
        "second link error",
        "third link collision",
        "temporary removal error",
      ]
    ) {
      await t.step(scenario, async () => {
        const output = `${directory}/${scenario.replaceAll(" ", "-")}`;
        const originalOpen = Deno.open;
        const originalLink = Deno.link;
        const originalRemove = Deno.remove;
        const failure = new Error(`Injected ${scenario}`);
        let opened = 0;
        let linked = 0;
        let removalFailed = false;
        let partialWrites = 0;
        // Inject failures at actual filesystem boundaries, not inside production code.
        Deno.open = async (path, options) => {
          opened++;
          if (scenario === "third open error" && opened === 3) throw failure;
          const file = await originalOpen(path, options);
          const write = file.write.bind(file);
          let writes = 0;
          if (
            scenario === "short writes" ||
            ((scenario === "zero write" || scenario === "write error") &&
              opened === 2)
          ) {
            file.write = async (bytes) => {
              if (writes++ > 0 && scenario === "zero write") return 0;
              if (writes > 1 && scenario === "write error") throw failure;
              const written = await write(
                bytes.subarray(0, Math.min(bytes.length, 257)),
              );
              if (written < bytes.length) partialWrites++;
              return written;
            };
          }
          if (scenario === "sync error" && opened === 2) {
            file.sync = () => Promise.reject(failure);
          }
          return file;
        };
        Deno.link = async (oldpath, newpath) => {
          linked++;
          if (scenario === "second link error" && linked === 2) throw failure;
          if (scenario === "third link collision" && linked === 3) {
            await Deno.writeTextFile(newpath, "concurrent creator's key", {
              createNew: true,
            });
          }
          await originalLink(oldpath, newpath);
        };
        Deno.remove = async (path, options) => {
          if (
            scenario === "temporary removal error" && !removalFailed &&
            String(path).endsWith(".tmp")
          ) {
            removalFailed = true;
            throw failure;
          }
          await originalRemove(path, options);
        };
        try {
          if (scenario === "short writes") {
            const saved = await saveFlashIdentity(output, material!);
            assert(partialWrites > 0, "Short-write path was not exercised");
            assertEquals(
              (await entryNames(output)).join(","),
              "identity.kem.private,identity.public.json,identity.sign.private",
            );
            assertEquals(
              JSON.stringify(
                await readPublicIdentity(saved.publicIdentityPath),
              ),
              JSON.stringify(material!.publicIdentity),
            );
            for (
              const key of [
                { path: saved.kemPrivateKeyPath, bytes: originals[0] },
                { path: saved.signingPrivateKeyPath, bytes: originals[1] },
              ]
            ) {
              const actual = await readPrivateKey(key.path, key.bytes.length);
              try {
                assertBytesEqual(
                  actual,
                  key.bytes,
                  "Short writes corrupted saved material",
                );
              } finally {
                actual.fill(0);
              }
            }
          } else {
            const error = await assertRejects(() =>
              saveFlashIdentity(output, material!)
            );
            if (scenario === "zero write") {
              assertEquals(error.message, "Failed to write key material");
              assert(
                partialWrites > 0,
                "Zero write did not follow a partial key write",
              );
            } else if (scenario === "third link collision") {
              assert(
                error instanceof Deno.errors.AlreadyExists,
                `Unexpected collision failure: ${error}`,
              );
              assertEquals(
                await Deno.readTextFile(`${output}/identity.sign.private`),
                "concurrent creator's key",
              );
            } else {
              assertEquals(
                error,
                failure,
                "Cleanup masked the injected failure",
              );
            }
            assertEquals(
              (await entryNames(output)).join(","),
              scenario === "third link collision"
                ? "identity.sign.private"
                : "",
              "Rollback left committed or temporary key material",
            );
            if (scenario === "write error") {
              assert(
                partialWrites > 0,
                "Write error did not follow a partial key write",
              );
            }
            if (scenario === "third open error") assertEquals(opened, 3);
            if (scenario === "second link error") assertEquals(linked, 2);
            if (scenario === "third link collision") assertEquals(linked, 3);
            if (scenario === "temporary removal error") {
              assert(
                removalFailed,
                "Temporary removal failure was not exercised",
              );
            }
          }
          assertBytesEqual(
            material!.kemPrivateKey,
            originals[0],
            "Saving modified the caller's KEM private key",
          );
          assertBytesEqual(
            material!.signingPrivateKey,
            originals[1],
            "Saving modified the caller's signing private key",
          );
        } finally {
          Deno.open = originalOpen;
          Deno.link = originalLink;
          Deno.remove = originalRemove;
        }
      });
    }
  } finally {
    material?.kemPrivateKey.fill(0);
    material?.signingPrivateKey.fill(0);
    for (const bytes of originals) bytes.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});
