import {
  decodeBase64,
  encodeBase64,
  generateFlashIdentity,
  verifyFlashIdentity,
} from "../src/identity.ts";
import { saveFlashIdentity } from "../src/keyfiles.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
} from "./helpers.ts";

const CLI = import.meta.resolve("../src/cli.ts");
const WASM_FILES = ["algorithms.json", "aegis-pqc.wasm"].map((name) =>
  decodeURIComponent(new URL(`../wasm/gen/${name}`, import.meta.url).pathname)
);
const decoder = new TextDecoder();
const KEY_NAMES = [
  "identity.public.json",
  "identity.kem.private",
  "identity.sign.private",
];

async function runCli(
  directory: string,
  args: string[],
  permissions: { readDirectory?: boolean; writeDirectory?: boolean } = {},
) {
  const readPermissions = [...WASM_FILES];
  if (permissions.readDirectory !== false) readPermissions.push(directory);
  const child = new Deno.Command(Deno.execPath(), {
    args: [
      "run",
      "--no-prompt",
      "--no-lock",
      `--allow-read=${readPermissions.join(",")}`,
      ...(permissions.writeDirectory === false
        ? []
        : [`--allow-write=${directory}`]),
      CLI,
      ...args,
    ],
    cwd: directory,
    stdin: "null",
    stdout: "piped",
    stderr: "piped",
  });
  return await child.output();
}

function assertSuccess(result: Deno.CommandOutput): string {
  assert(result.success, decoder.decode(result.stderr));
  assertEquals(result.code, 0);
  return decoder.decode(result.stdout);
}

function assertFailure(result: Deno.CommandOutput, message: string): void {
  assert(
    !result.success,
    `CLI unexpectedly succeeded: ${decoder.decode(result.stdout)}`,
  );
  assertEquals(result.code, 1);
  assertEquals(
    decoder.decode(result.stdout),
    "",
    "Failed command reported success",
  );
  const stderr = decoder.decode(result.stderr);
  assert(stderr.startsWith("aegis-flash: "), stderr);
  assert(
    stderr.includes(message),
    `Expected ${JSON.stringify(message)}, got ${stderr}`,
  );
}

async function entryNames(directory: string): Promise<string[]> {
  const names: string[] = [];
  for await (const entry of Deno.readDir(directory)) names.push(entry.name);
  return names.sort();
}

async function assertNoTemporaries(directory: string): Promise<void> {
  for await (const entry of Deno.readDir(directory)) {
    assert(
      !entry.name.endsWith(".tmp"),
      `Temporary output remains: ${entry.name}`,
    );
    if (entry.isDirectory) {
      await assertNoTemporaries(`${directory}/${entry.name}`);
    }
  }
}

Deno.test("CLI help and version aliases need no user-file or write permissions", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-help-" });
  const permissions = { readDirectory: false, writeDirectory: false };
  try {
    const version = assertSuccess(
      await runCli(directory, ["version"], permissions),
    ).trim();
    assert(/^\d+\.\d+\.\d+$/.test(version), `Invalid version: ${version}`);
    for (const args of [[], ["help"], ["--help"], ["-h"], ["--version"]]) {
      await t.step(args.join(" ") || "no command", async () => {
        const result = await runCli(directory, args, permissions);
        const stdout = assertSuccess(result);
        assertEquals(decoder.decode(result.stderr), "");
        if (args[0] === "--version") {
          assertEquals(stdout.trim(), version);
        } else {
          for (
            const text of [
              `AEGIS Flash ${version}`,
              "flash-keys verify",
              "--trusted-fingerprint",
              "--force",
              "decrypt",
            ]
          ) assert(stdout.includes(text), `Help is missing ${text}`);
        }
        assertEquals((await entryNames(directory)).length, 0);
      });
    }
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI accepts inline paths beginning with -- without truncating their values", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-inline-" });
  try {
    for (const output of ["--notes", "--notes=archive"]) {
      await t.step(`output ${output}`, async () => {
        const stdout = assertSuccess(
          await runCli(directory, [
            "flash-keys",
            `--output=${output}`,
            "--count=1",
          ]),
        );
        assert(
          stdout.includes(`Public bundle: ${output}/identity.public.json`),
          "CLI did not preserve the inline output path",
        );
        assertEquals(
          (await entryNames(`${directory}/${output}`)).join(","),
          KEY_NAMES.slice().sort().join(","),
          "Inline path did not receive the complete identity",
        );
        await assertNoTemporaries(directory);
      });
    }
    await t.step("inline input path", async () => {
      const publicPath = `${directory}/--notes/identity.public.json`;
      const identity = await verifyFlashIdentity(
        await Deno.readTextFile(publicPath),
      );
      await Deno.copyFile(publicPath, `${directory}/--identity.json`);
      const stdout = assertSuccess(
        await runCli(directory, [
          "flash-keys",
          "verify",
          "--input=--identity.json",
          "--trusted-fingerprint",
          identity.fingerprint,
        ]),
      );
      assertEquals(
        stdout.trim(),
        `Flash identity is valid and trusted: ${identity.fingerprint}`,
      );
    });
    assertEquals(
      (await entryNames(directory)).join(","),
      ["--identity.json", "--notes", "--notes=archive"].sort().join(","),
      "CLI created an output using a truncated inline value",
    );
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI count boundaries use the correct layout and refuse existing keys", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-count-" });
  try {
    for (const count of [1, 3, 100]) {
      await t.step(`count=${count}`, async () => {
        const output = `${directory}/count-${count}`;
        const args = ["flash-keys", "--output", output, `--count=${count}`];
        const result = await runCli(directory, args);
        const stdout = assertSuccess(result);
        assertEquals(stdout.match(/^Generated identity /gm)?.length, count);
        assert(
          stdout.includes(`Generated identity ${count}/${count}:`),
          stdout,
        );
        assert(
          decoder.decode(result.stderr).includes(
            "Private-key files are unencrypted",
          ),
          "Key generation omitted the private-key warning",
        );
        const expectedDirectories = Array.from(
          { length: count },
          (_, index) => `identity-${index + 1}`,
        );
        assertEquals(
          (await entryNames(output)).join(","),
          (count === 1 ? KEY_NAMES.slice() : expectedDirectories).sort().join(
            ",",
          ),
          "Unexpected key-generation layout",
        );
        const fingerprints = new Set<string>();
        for (
          const keys of count === 1
            ? [output]
            : expectedDirectories.map((name) => `${output}/${name}`)
        ) {
          assertEquals(
            (await entryNames(keys)).join(","),
            KEY_NAMES.slice().sort().join(","),
          );
          const identity = await verifyFlashIdentity(
            await Deno.readTextFile(`${keys}/identity.public.json`),
          );
          fingerprints.add(identity.fingerprint);
          assertEquals(
            (await Deno.stat(`${keys}/identity.kem.private`)).size,
            3168,
          );
          assertEquals(
            (await Deno.stat(`${keys}/identity.sign.private`)).size,
            2560,
          );
        }
        assertEquals(
          fingerprints.size,
          count,
          "Generated identities reused a fingerprint",
        );

        const first = count === 1 ? output : `${output}/identity-1`;
        const originals: Uint8Array[] = [];
        try {
          for (const name of KEY_NAMES) {
            originals.push(await Deno.readFile(`${first}/${name}`));
          }
          assertFailure(
            await runCli(directory, args),
            "Refusing to overwrite existing key file",
          );
          for (let index = 0; index < KEY_NAMES.length; index++) {
            const actual = await Deno.readFile(`${first}/${KEY_NAMES[index]}`);
            try {
              assertBytesEqual(
                actual,
                originals[index],
                "Refused key generation changed an existing key",
              );
            } finally {
              actual.fill(0);
            }
          }
          await assertNoTemporaries(output);
        } finally {
          for (const bytes of originals) bytes.fill(0);
        }
      });
    }
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI rejects malformed, duplicate, unknown and positional arguments without outputs", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-invalid-" });
  const cases: Array<{ name: string; args: string[]; error: string }> = [
    ...["0", "-1", "101", "1.5", "not-a-number", "Infinity", "9007199254740992"]
      .map((count) => ({
        name: `invalid count ${count}`,
        args: ["flash-keys", "--count", count],
        error: "--count must be an integer from 1 to 100",
      })),
    {
      name: "unknown command",
      args: ["not-a-command"],
      error: "Unknown command",
    },
    {
      name: "nameless flag",
      args: ["flash-keys", "--=1"],
      error: "Invalid or repeated option",
    },
    {
      name: "duplicate flag",
      args: ["flash-keys", "--count", "1", "--count=2"],
      error: "Invalid or repeated option",
    },
    {
      name: "duplicate force",
      args: ["encrypt", "--force", "--force"],
      error: "Invalid or repeated option",
    },
    {
      name: "missing value",
      args: ["flash-keys", "--output"],
      error: "--output requires a value",
    },
    {
      name: "empty inline value",
      args: ["flash-keys", "--output="],
      error: "--output requires a value",
    },
    {
      name: "flag instead of value",
      args: ["encrypt", "--input", "--output", "out"],
      error: "--input requires a value",
    },
    ...["--notes", "--", "--count=1"].map((value) => ({
      name: `separate leading-dash output ${value}`,
      args: ["flash-keys", "--output", value],
      error: "--output requires a value",
    })),
    {
      name: "force with value",
      args: ["decrypt", "--force=true"],
      error: "--force does not take a value",
    },
    ...[["flash-keys"], ["flash-keys", "verify"], ["encrypt"], ["decrypt"]].map(
      (command) => ({
        name: `${command.join(" ")} unknown option`,
        args: [...command, "--unknown=value"],
        error: "Unknown option: --unknown",
      }),
    ),
    {
      name: "unknown key action",
      args: ["flash-keys", "unexpected"],
      error: "Unknown flash-keys action",
    },
    {
      name: "verify positional",
      args: ["flash-keys", "verify", "unexpected"],
      error: "Unexpected argument after flash-keys verify",
    },
    ...["encrypt", "decrypt"].map((command) => ({
      name: `${command} positional`,
      args: [command, "unexpected"],
      error: "does not take positional arguments",
    })),
    ...[["encrypt"], ["decrypt"], ["flash-keys", "verify"]].map((command) => ({
      name: `${command.join(" ")} missing input`,
      args: command,
      error: "Missing required --input",
    })),
    {
      name: "verify missing trust",
      args: ["flash-keys", "verify", "--input", "missing.json"],
      error: "Missing required --trusted-fingerprint",
    },
    {
      name: "encrypt missing output",
      args: ["encrypt", "--input", "missing.bin"],
      error: "Missing required --output",
    },
    {
      name: "malformed inline count",
      args: ["flash-keys", "--count=1=2"],
      error: "--count must be an integer from 1 to 100",
    },
  ];
  try {
    for (const testCase of cases) {
      await t.step(testCase.name, async () => {
        const working = await Deno.makeTempDir({
          dir: directory,
          prefix: "case-",
        });
        try {
          assertFailure(await runCli(working, testCase.args), testCase.error);
          assertEquals(
            (await entryNames(working)).length,
            0,
            "Invalid arguments created output",
          );
        } finally {
          await Deno.remove(working, { recursive: true });
        }
      });
    }
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI verifies signed identities against independently supplied trust", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-verify-" });
  let material: Awaited<ReturnType<typeof generateFlashIdentity>> | undefined;
  try {
    material = await generateFlashIdentity();
    const saved = await saveFlashIdentity(`${directory}/keys`, material);
    const identity = material.publicIdentity;
    const signature = decodeBase64(identity.signature);
    signature[0] ^= 1;
    const tampered = `${directory}/tampered.json`;
    await Deno.writeTextFile(
      tampered,
      JSON.stringify({ ...identity, signature: encodeBase64(signature) }),
    );
    const mismatch = `${identity.fingerprint[0] === "0" ? "1" : "0"}${
      identity.fingerprint.slice(1)
    }`;
    for (
      const testCase of [
        {
          name: "trusted uppercase fingerprint",
          input: saved.publicIdentityPath,
          fingerprint: identity.fingerprint.toUpperCase(),
        },
        {
          name: "different trust",
          input: saved.publicIdentityPath,
          fingerprint: mismatch,
          error: "does not match the trusted fingerprint",
        },
        {
          name: "malformed trust",
          input: saved.publicIdentityPath,
          fingerprint: "not-a-fingerprint",
          error: "64 hex characters",
        },
        {
          name: "invalid self-signature",
          input: tampered,
          fingerprint: identity.fingerprint,
          error: "signature is invalid",
        },
      ]
    ) {
      await t.step(testCase.name, async () => {
        const result = await runCli(directory, [
          "flash-keys",
          "verify",
          "--input",
          testCase.input,
          "--trusted-fingerprint",
          testCase.fingerprint,
        ]);
        if (testCase.error) assertFailure(result, testCase.error);
        else {
          assertEquals(
            assertSuccess(result).trim(),
            `Flash identity is valid and trusted: ${identity.fingerprint}`,
          );
          assertEquals(decoder.decode(result.stderr), "");
        }
      });
    }
  } finally {
    material?.kemPrivateKey.fill(0);
    material?.signingPrivateKey.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI streams round-trips and force replaces only successful outputs", async (t) => {
  const directory = await Deno.makeTempDir({ prefix: "aegis-cli-" });
  const plaintext = Uint8Array.from(
    { length: 2055 },
    (_, index) => (index * 13) % 256,
  );
  try {
    const keysDirectory = `${directory}/flash-keys`;
    assertSuccess(await runCli(directory, ["flash-keys"]));
    const identity = JSON.parse(
      await Deno.readTextFile(`${keysDirectory}/identity.public.json`),
    );
    const inputPath = `${directory}/input.bin`;
    const encryptedPath = `${directory}/input.aegis`;
    const decryptedPath = `${directory}/output.bin`;
    await Deno.writeFile(inputPath, plaintext);
    const encryptArgs = [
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
    ];
    const decryptArgs = [
      "decrypt",
      "--input",
      encryptedPath,
      "--output",
      decryptedPath,
      "--private-key",
      `${keysDirectory}/identity.kem.private`,
      "--expected-fingerprint",
      identity.fingerprint,
    ];
    assertSuccess(await runCli(directory, encryptArgs));
    assertSuccess(await runCli(directory, decryptArgs));
    const roundTrip = await Deno.readFile(decryptedPath);
    try {
      assertBytesEqual(roundTrip, plaintext);
    } finally {
      roundTrip.fill(0);
    }

    const sentinel = Uint8Array.of(9, 0, 8, 255, 7);
    for (
      const operation of [
        { name: "encrypt", args: encryptArgs, output: encryptedPath },
        { name: "decrypt", args: decryptArgs, output: decryptedPath },
      ]
    ) {
      await t.step(
        `${operation.name} overwrite refusal and force`,
        async () => {
          await Deno.writeFile(operation.output, sentinel);
          assertFailure(
            await runCli(directory, operation.args),
            "Output already exists",
          );
          assertBytesEqual(await Deno.readFile(operation.output), sentinel);
          assert(
            assertSuccess(
              await runCli(directory, [...operation.args, "--force"]),
            ).startsWith(
              operation.name === "encrypt" ? "Encrypted " : "Decrypted ",
            ),
            "CLI omitted completion message",
          );
          if (operation.name === "encrypt") {
            assertSuccess(await runCli(directory, [...decryptArgs, "--force"]));
          }
          const actual = await Deno.readFile(decryptedPath);
          try {
            assertBytesEqual(
              actual,
              plaintext,
              "Forced replacement did not round-trip",
            );
          } finally {
            actual.fill(0);
          }
          await assertNoTemporaries(directory);
        },
      );
    }

    await t.step("decrypt without optional expected fingerprint", async () => {
      assertSuccess(
        await runCli(directory, [...decryptArgs.slice(0, -2), "--force"]),
      );
      const actual = await Deno.readFile(decryptedPath);
      try {
        assertBytesEqual(actual, plaintext);
      } finally {
        actual.fill(0);
      }
    });

    const ciphertext = await Deno.readFile(encryptedPath);
    for (const chunkSize of ["1023", "4194305", "1.5", "not-a-number"]) {
      await t.step(
        `failed forced encryption preserves output, chunk-size=${chunkSize}`,
        async () => {
          assertFailure(
            await runCli(directory, [
              ...encryptArgs.slice(0, -1),
              chunkSize,
              "--force",
            ]),
            "Chunk size must be an integer",
          );
          assertBytesEqual(
            await Deno.readFile(encryptedPath),
            ciphertext,
            "Failed forced encryption replaced the output",
          );
          await assertNoTemporaries(directory);
        },
      );
    }
    const otherKeysDirectory = `${directory}/other-keys`;
    assertSuccess(
      await runCli(directory, ["flash-keys", "--output", otherKeysDirectory]),
    );
    const modified = ciphertext.slice();
    modified[modified.length - 1] ^= 1;
    const modifiedPath = `${directory}/modified.aegis`;
    const truncatedPath = `${directory}/missing-final.aegis`;
    await Deno.writeFile(modifiedPath, modified);
    await Deno.writeFile(
      truncatedPath,
      ciphertext.subarray(0, ciphertext.length - 21),
    );
    const mismatch = `${identity.fingerprint[0] === "0" ? "1" : "0"}${
      identity.fingerprint.slice(1)
    }`;
    for (
      const testCase of [
        {
          name: "modified final tag",
          input: modifiedPath,
          fingerprint: identity.fingerprint,
          key: `${keysDirectory}/identity.kem.private`,
          error: "authentication failed",
        },
        {
          name: "missing final frame",
          input: truncatedPath,
          fingerprint: identity.fingerprint,
          key: `${keysDirectory}/identity.kem.private`,
          error: "Truncated",
        },
        {
          name: "different recipient",
          input: encryptedPath,
          fingerprint: mismatch,
          key: `${keysDirectory}/identity.kem.private`,
          error: "different flash identity",
        },
        {
          name: "wrong private key",
          input: encryptedPath,
          fingerprint: identity.fingerprint,
          key: `${otherKeysDirectory}/identity.kem.private`,
          error: "authentication failed",
        },
      ]
    ) {
      for (const existing of [false, true]) {
        await t.step(
          `${testCase.name}, ${
            existing ? "preserve existing" : "no partial output"
          }`,
          async () => {
            const output = existing ? decryptedPath : `${directory}/absent.bin`;
            if (existing) await Deno.writeFile(output, sentinel);
            assertFailure(
              await runCli(directory, [
                "decrypt",
                "--input",
                testCase.input,
                "--output",
                output,
                "--private-key",
                testCase.key,
                "--expected-fingerprint",
                testCase.fingerprint,
                "--force",
              ]),
              testCase.error,
            );
            if (existing) {
              assertBytesEqual(await Deno.readFile(output), sentinel);
            } else {
              const error = await assertRejects(() => Deno.stat(output));
              assert(
                error instanceof Deno.errors.NotFound,
                "Failed decryption created partial output",
              );
            }
            await assertNoTemporaries(directory);
          },
        );
      }
    }
  } finally {
    plaintext.fill(0);
    await Deno.remove(directory, { recursive: true });
  }
});

Deno.test("CLI no-prompt rejects missing scoped read/write grants without changing outputs", async (t) => {
  const directory = await Deno.makeTempDir({
    prefix: "aegis-cli-permissions-",
  });
  const sentinel = Uint8Array.of(1, 3, 5, 7);
  try {
    const keysDirectory = `${directory}/keys`;
    assertSuccess(
      await runCli(directory, ["flash-keys", "--output", keysDirectory]),
    );
    const identity = JSON.parse(
      await Deno.readTextFile(`${keysDirectory}/identity.public.json`),
    );
    const input = `${directory}/input.bin`;
    const encrypted = `${directory}/input.aegis`;
    const output = `${directory}/output.bin`;
    await Deno.writeFile(input, sentinel);
    const encryptArgs = [
      "encrypt",
      "--input",
      input,
      "--output",
      encrypted,
      "--recipient",
      `${keysDirectory}/identity.public.json`,
      "--trusted-fingerprint",
      identity.fingerprint,
      "--force",
    ];
    assertSuccess(await runCli(directory, encryptArgs));
    const encryptedOriginal = await Deno.readFile(encrypted);
    await Deno.writeFile(output, sentinel);
    const decryptArgs = [
      "decrypt",
      "--input",
      encrypted,
      "--output",
      output,
      "--private-key",
      `${keysDirectory}/identity.kem.private`,
      "--force",
    ];
    for (
      const testCase of [
        {
          name: "keygen write",
          args: ["flash-keys", "--output", `${directory}/denied-keys`],
          permissions: { writeDirectory: false },
          error: "Requires write access",
        },
        {
          name: "verify read",
          args: [
            "flash-keys",
            "verify",
            "--input",
            `${keysDirectory}/identity.public.json`,
            "--trusted-fingerprint",
            identity.fingerprint,
          ],
          permissions: { readDirectory: false },
          error: "Requires read access",
        },
        ...[{ name: "encrypt", args: encryptArgs }, {
          name: "decrypt",
          args: decryptArgs,
        }].flatMap((operation) => [
          {
            name: `${operation.name} read`,
            args: operation.args,
            permissions: { readDirectory: false },
            error: "Requires read access",
          },
          {
            name: `${operation.name} write`,
            args: operation.args,
            permissions: { writeDirectory: false },
            error: "Requires write access",
          },
        ]),
      ]
    ) {
      await t.step(testCase.name, async () => {
        assertFailure(
          await runCli(directory, testCase.args, testCase.permissions),
          testCase.error,
        );
        assertBytesEqual(await Deno.readFile(encrypted), encryptedOriginal);
        assertBytesEqual(await Deno.readFile(output), sentinel);
        const error = await assertRejects(() =>
          Deno.stat(`${directory}/denied-keys`)
        );
        assert(
          error instanceof Deno.errors.NotFound,
          "Denied key generation created an output directory",
        );
        await assertNoTemporaries(directory);
      });
    }
  } finally {
    await Deno.remove(directory, { recursive: true });
  }
});
