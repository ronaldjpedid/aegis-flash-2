# CLI Integration: Deno Subprocesses

The product requires Deno 2.x, even when the caller uses another runtime.
Use the current checkout's `src/cli.ts`; no global installation is required.
Use absolute, application-controlled paths for the checkout, executable, and
permission roots. Never interpolate untrusted arguments into a shell command.

## Deno Caller

The parent process needs `--allow-run` scoped to the Deno executable. Child
permissions must also be granted explicitly; a subprocess is a separate
permission boundary, not a way to sandbox arbitrary code.

```ts
const checkout = "/absolute/path/to/aegis-flash";
const workspace = "/absolute/path/to/application-data";

async function runAegis(args: string[]): Promise<void> {
  const command = new Deno.Command(Deno.execPath(), {
    args: [
      "run",
      "--no-prompt",
      `--allow-read=${checkout}/wasm/gen,${workspace}/keys,${workspace}/input,${workspace}/output`,
      `--allow-write=${workspace}/output`,
      `${checkout}/src/cli.ts`,
      ...args,
    ],
    stdout: "piped",
    stderr: "piped",
  });
  const { code, stderr } = await command.output();
  if (code !== 0) {
    throw new Error(
      `AEGIS Flash exited ${code}: ${new TextDecoder().decode(stderr)}`,
    );
  }
}

// Obtain this pin independently, not from the recipient file being verified.
const trustedFingerprint = "<64-hex-fingerprint>";
await runAegis([
  "encrypt",
  "--input", `${workspace}/input/secret.bin`,
  "--output", `${workspace}/output/secret.aegis`,
  "--recipient", `${workspace}/keys/identity.public.json`,
  "--trusted-fingerprint", trustedFingerprint,
]);
await runAegis([
  "decrypt",
  "--input", `${workspace}/output/secret.aegis`,
  "--output", `${workspace}/output/secret.clear`,
  "--private-key", `${workspace}/keys/identity.kem.private`,
  "--expected-fingerprint", trustedFingerprint,
]);
```

Create the input/output directories before running these examples. For identity
generation, use a separate child command with read/write access to the key
directory and `flash-keys --output DIR`. Its stdout contains the generated
fingerprint and file paths, not private-key contents. Do not treat that local
output as independent authentication of somebody else's identity.

## Node.js Caller (ESM)

Node.js may launch the Deno CLI; it cannot run the Deno library directly. Use
`execFile`, not a shell. This example assumes identities and directories already
exist and that the recipient pin was authenticated independently.

```js
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const denoExecutable = "/absolute/path/to/deno";
const checkout = "/absolute/path/to/aegis-flash";
const workspace = "/absolute/path/to/application-data";
const trustedFingerprint = "<64-hex-fingerprint>";

// Rejection means failure; propagate it rather than reporting success.
await execFileAsync(denoExecutable, [
  "run",
  "--no-prompt",
  `--allow-read=${checkout}/wasm/gen,${workspace}/keys,${workspace}/input,${workspace}/output`,
  `--allow-write=${workspace}/output`,
  `${checkout}/src/cli.ts`,
  "encrypt",
  "--input", `${workspace}/input/secret.bin`,
  "--output", `${workspace}/output/secret.aegis`,
  "--recipient", `${workspace}/keys/identity.public.json`,
  "--trusted-fingerprint", trustedFingerprint,
]);
```

## Commands and Output Handling

| Command | Required options | Optional options |
|---------|------------------|------------------|
| `flash-keys` | None (default directory: `flash-keys`) | `--output`, `--count` (1–100) |
| `flash-keys verify` | `--input`, `--trusted-fingerprint` | None |
| `encrypt` | `--input`, `--output`, `--recipient`, `--trusted-fingerprint` | `--chunk-size` (1024–4194304), `--force` |
| `decrypt` | `--input`, `--output`, `--private-key` | `--expected-fingerprint`, `--force` |
| `help`, `version` | None | None |

- Generated files are `identity.public.json`, `identity.kem.private`, and
  `identity.sign.private`. Private keys are raw, unencrypted bytes.
- Encryption creates one authenticated container; there is no sidecar or
  file-signing command.
- Successful CLI completion exits with `0`; handled command failures exit with
  `1`. Treat every nonzero exit or process-launch failure as an error. Stderr
  can also contain a warning on success; it is not an exit-status substitute.
- File outputs are committed only after the operation finishes. Existing
  outputs fail unless `--force` is set; key generation never overwrites keys.
- Output directories require read permission for metadata/overwrite checks and
  hard-link commits as well as write permission. Use `--no-prompt` in automation
  so missing permissions fail rather than waiting for terminal input.
- CLI `--expected-fingerprint` pins the recipient identity recorded in the
  container; it does not authenticate a sender.
