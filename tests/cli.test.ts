import { assert, assertBytesEqual } from "./helpers.ts";

const CLI = import.meta.resolve("../src/cli.ts");

async function runCli(directory: string, args: string[]) {
  const readPermissions = `${Deno.cwd()}/wasm/gen,${directory}`;
  const child = new Deno.Command(Deno.execPath(), {
    args: [
      "run",
      `--allow-read=${readPermissions}`,
      `--allow-write=${directory}`,
      CLI,
      ...args,
    ],
    cwd: Deno.cwd(),
    stdout: "piped",
    stderr: "piped",
  });
  return await child.output();
}

Deno.test("CLI generates paired keys and streams encrypt/decrypt", async () => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-" });
  try {
    const keysDirectory = `${directory}/keys`;
    const keygen = await runCli(directory, [
      "flash-keys",
      "--output",
      keysDirectory,
    ]);
    assert(keygen.success, new TextDecoder().decode(keygen.stderr));

    const identity = JSON.parse(
      await Deno.readTextFile(`${keysDirectory}/identity.public.json`),
    );
    const plaintext = Uint8Array.from(
      { length: 2055 },
      (_, index) => (index * 13) % 256,
    );
    const inputPath = `${directory}/input.bin`;
    const encryptedPath = `${directory}/input.aegis`;
    const decryptedPath = `${directory}/output.bin`;
    await Deno.writeFile(inputPath, plaintext);

    const encrypted = await runCli(directory, [
      "encrypt",
      "--input",
      inputPath,
      "--output",
      encryptedPath,
      "--recipient",
      `${keysDirectory}/identity.public.json`,
      "--trusted-fingerprint",
      identity.fingerprint,
      "--chunk-size",
      "1024",
    ]);
    assert(encrypted.success, new TextDecoder().decode(encrypted.stderr));

    const decrypted = await runCli(directory, [
      "decrypt",
      "--input",
      encryptedPath,
      "--output",
      decryptedPath,
      "--private-key",
      `${keysDirectory}/identity.kem.private`,
      "--expected-fingerprint",
      identity.fingerprint,
    ]);
    assert(decrypted.success, new TextDecoder().decode(decrypted.stderr));
    assertBytesEqual(await Deno.readFile(decryptedPath), plaintext);

    const invalid = await runCli(directory, ["encrypt", "--input", inputPath]);
    assert(
      !invalid.success,
      "CLI accepted missing required encryption options",
    );
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});
