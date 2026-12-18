import { KEM } from "./vendor/pqclean/wasm/index.ts";
import { decryptFile, encryptFile } from "./files.ts";
import {
  assertTrustedFlashIdentity,
  generateFlashIdentity,
} from "./identity.ts";
import {
  readPrivateKey,
  readPublicIdentity,
  saveFlashIdentity,
} from "./keyfiles.ts";

const VERSION = "2.0.0";
const HELP = `AEGIS Flash ${VERSION}

Deno-native post-quantum file encryption and paired flash identities.

Usage:
  aegis-flash flash-keys [--output DIR] [--count N]
  aegis-flash flash-keys verify --input IDENTITY.json --trusted-fingerprint SHA256
  aegis-flash encrypt --input FILE --output FILE --recipient IDENTITY.json --trusted-fingerprint SHA256 [--chunk-size BYTES] [--force]
  aegis-flash decrypt --input FILE --output FILE --private-key KEYFILE [--expected-fingerprint SHA256] [--force]
  aegis-flash version
  aegis-flash help

Commands:
  flash-keys  Generate a paired ML-KEM-1024 / ML-DSA-44 identity, or verify its public bundle.
  encrypt     Stream-encrypt a file to a trusted identity using the versioned Aegis container.
  decrypt     Stream-decrypt a container using the identity's ML-KEM private key.

Security:
  The private-key files are raw and unencrypted, created with owner-only permissions on POSIX.
  Back them up securely. The identity fingerprint must be authenticated out of band.
  Use narrowly scoped Deno permissions; do not grant --allow-all to untrusted input.
`;

interface ParsedArguments {
  positional: string[];
  options: Map<string, string | true>;
}

function parseArguments(args: string[]): ParsedArguments {
  const positional: string[] = [];
  const options = new Map<string, string | true>();
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const option = arg.slice(2);
    const separator = option.indexOf("=");
    const name = separator < 0 ? option : option.slice(0, separator);
    const inlineValue = separator < 0 ? undefined : option.slice(separator + 1);
    if (!name || options.has(name)) {
      throw new TypeError(`Invalid or repeated option: ${arg}`);
    }
    if (name === "force") {
      if (inlineValue !== undefined) {
        throw new TypeError("--force does not take a value");
      }
      options.set(name, true);
      continue;
    }
    const value = inlineValue ?? args[++index];
    if (!value || (inlineValue === undefined && value.startsWith("--"))) {
      throw new TypeError(`--${name} requires a value`);
    }
    options.set(name, value);
  }
  return { positional, options };
}

function optionString(
  options: Map<string, string | true>,
  name: string,
  required = false,
): string | undefined {
  const value = options.get(name);
  if (value === true) throw new TypeError(`--${name} requires a value`);
  if (value === undefined && required) {
    throw new TypeError(`Missing required --${name}`);
  }
  return value;
}

function assertOnlyOptions(
  options: Map<string, string | true>,
  allowed: string[],
): void {
  for (const name of options.keys()) {
    if (!allowed.includes(name)) {
      throw new TypeError(`Unknown option: --${name}`);
    }
  }
}

async function runFlashKeys(parsed: ParsedArguments): Promise<void> {
  if (parsed.positional[0] === "verify") {
    if (parsed.positional.length > 1) {
      throw new TypeError("Unexpected argument after flash-keys verify");
    }
    assertOnlyOptions(parsed.options, ["input", "trusted-fingerprint"]);
    const inputPath = optionString(parsed.options, "input", true)!;
    const trustedFingerprint = optionString(
      parsed.options,
      "trusted-fingerprint",
      true,
    )!;
    const identity = await readPublicIdentity(inputPath);
    await assertTrustedFlashIdentity(identity, trustedFingerprint);
    console.log(`Flash identity is valid and trusted: ${identity.fingerprint}`);
    return;
  }
  if (parsed.positional.length > 0) {
    throw new TypeError(`Unknown flash-keys action: ${parsed.positional[0]}`);
  }
  assertOnlyOptions(parsed.options, ["output", "count"]);
  const output = optionString(parsed.options, "output") ?? "flash-keys";
  const countText = optionString(parsed.options, "count");
  const count = countText === undefined ? 1 : Number(countText);
  if (!Number.isSafeInteger(count) || count < 1 || count > 100) {
    throw new RangeError("--count must be an integer from 1 to 100");
  }

  for (let index = 0; index < count; index++) {
    const directory = count === 1 ? output : `${output}/identity-${index + 1}`;
    const material = await generateFlashIdentity();
    try {
      const paths = await saveFlashIdentity(directory, material);
      console.log(
        `Generated identity ${
          index + 1
        }/${count}: ${material.publicIdentity.fingerprint}`,
      );
      console.log(`  Public bundle: ${paths.publicIdentityPath}`);
      console.log(`  ML-KEM private key: ${paths.kemPrivateKeyPath}`);
      console.log(`  ML-DSA private key: ${paths.signingPrivateKeyPath}`);
    } finally {
      material.kemPrivateKey.fill(0);
      material.signingPrivateKey.fill(0);
    }
  }
  console.warn(
    "Private-key files are unencrypted. Restrict access and back them up securely.",
  );
}

async function runEncrypt(parsed: ParsedArguments): Promise<void> {
  if (parsed.positional.length > 0) {
    throw new TypeError("encrypt does not take positional arguments");
  }
  assertOnlyOptions(parsed.options, [
    "input",
    "output",
    "recipient",
    "trusted-fingerprint",
    "chunk-size",
    "force",
  ]);
  const inputPath = optionString(parsed.options, "input", true)!;
  const outputPath = optionString(parsed.options, "output", true)!;
  const recipientPath = optionString(parsed.options, "recipient", true)!;
  const trustedFingerprint = optionString(
    parsed.options,
    "trusted-fingerprint",
    true,
  )!;
  const chunkSizeText = optionString(parsed.options, "chunk-size");
  const chunkSize = chunkSizeText === undefined
    ? undefined
    : Number(chunkSizeText);
  const identity = await readPublicIdentity(recipientPath);
  await assertTrustedFlashIdentity(identity, trustedFingerprint);
  await encryptFile(inputPath, outputPath, identity, trustedFingerprint, {
    chunkSize,
    force: parsed.options.has("force"),
  });
  console.log(`Encrypted ${inputPath} to ${outputPath}`);
}

async function runDecrypt(parsed: ParsedArguments): Promise<void> {
  if (parsed.positional.length > 0) {
    throw new TypeError("decrypt does not take positional arguments");
  }
  assertOnlyOptions(parsed.options, [
    "input",
    "output",
    "private-key",
    "expected-fingerprint",
    "force",
  ]);
  const inputPath = optionString(parsed.options, "input", true)!;
  const outputPath = optionString(parsed.options, "output", true)!;
  const privateKeyPath = optionString(parsed.options, "private-key", true)!;
  const expectedFingerprint = optionString(
    parsed.options,
    "expected-fingerprint",
  );
  const kem = new KEM("ml-kem-1024");
  const privateKey = await readPrivateKey(privateKeyPath, kem.privateKeySize);
  try {
    await decryptFile(inputPath, outputPath, privateKey, expectedFingerprint, {
      force: parsed.options.has("force"),
    });
  } finally {
    privateKey.fill(0);
  }
  console.log(`Decrypted ${inputPath} to ${outputPath}`);
}

export async function runCli(args: string[] = Deno.args): Promise<void> {
  const [command = "help", ...commandArgs] = args;
  if (command === "help" || command === "--help" || command === "-h") {
    console.log(HELP);
    return;
  }
  if (command === "version" || command === "--version") {
    console.log(VERSION);
    return;
  }
  const parsed = parseArguments(commandArgs);
  switch (command) {
    case "flash-keys":
      await runFlashKeys(parsed);
      return;
    case "encrypt":
      await runEncrypt(parsed);
      return;
    case "decrypt":
      await runDecrypt(parsed);
      return;
    default:
      throw new TypeError(`Unknown command: ${command}. Run aegis-flash help.`);
  }
}

if (import.meta.main) {
  try {
    await runCli();
  } catch (error) {
    console.error(
      `aegis-flash: ${error instanceof Error ? error.message : String(error)}`,
    );
    Deno.exitCode = 1;
  }
}
