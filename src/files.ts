import {
  decryptStream,
  type EncryptOptions,
  encryptStream,
} from "./container.ts";

export interface FileOptions extends EncryptOptions {
  force?: boolean;
  maxInputBytes?: number;
}

function temporaryPath(path: string): string {
  const random = crypto.getRandomValues(new Uint8Array(12));
  const suffix = Array.from(
    random,
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
  return `${path}.aegis-${suffix}.tmp`;
}

async function pathExists(path: string): Promise<boolean> {
  try {
    await Deno.lstat(path);
    return true;
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return false;
    throw error;
  }
}

async function assertDifferentFiles(
  inputPath: string,
  outputPath: string,
): Promise<void> {
  if (inputPath === outputPath) {
    throw new Error("Input and output paths must be different");
  }
  try {
    const [inputRealPath, outputRealPath] = await Promise.all([
      Deno.realPath(inputPath),
      Deno.realPath(outputPath),
    ]);
    if (inputRealPath === outputRealPath) {
      throw new Error("Input and output paths resolve to the same file");
    }
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return;
    throw error;
  }
}

async function commitTemporaryFile(
  tempPath: string,
  outputPath: string,
  force: boolean,
): Promise<void> {
  if (force) {
    await Deno.rename(tempPath, outputPath);
    return;
  }
  // Linking is atomic and fails if outputPath already exists.
  await Deno.link(tempPath, outputPath);
  await Deno.remove(tempPath);
}

async function transformFile(
  inputPath: string,
  outputPath: string,
  force: boolean,
  maxInputBytes: number | undefined,
  transform: (
    source: ReadableStream<Uint8Array>,
    destination: WritableStream<Uint8Array>,
  ) => Promise<void>,
): Promise<void> {
  if (!inputPath || !outputPath) {
    throw new TypeError("Input and output paths are required");
  }
  await assertDifferentFiles(inputPath, outputPath);
  if (!force && await pathExists(outputPath)) {
    throw new Error(`Output already exists: ${outputPath}`);
  }

  const input = await Deno.open(inputPath, { read: true });
  const tempPath = temporaryPath(outputPath);
  let output: Deno.FsFile | undefined;
  try {
    output = await Deno.open(tempPath, {
      write: true,
      createNew: true,
      mode: 0o600,
    });
    let totalRead = 0;
    const source = input.readable.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          totalRead += chunk.byteLength;
          if (maxInputBytes !== undefined && totalRead > maxInputBytes) {
            throw new RangeError(
              `Input exceeds configured file limit of ${maxInputBytes} bytes`,
            );
          }
          controller.enqueue(chunk);
        },
      }),
    );
    await transform(source, output.writable);
    try {
      output.close();
    } catch {
      // The writable stream may have already closed the underlying file.
    }
    output = undefined;
    await commitTemporaryFile(tempPath, outputPath, force);
  } catch (error) {
    try {
      output?.close();
    } catch {
      // The stream may have already closed the underlying file.
    }
    try {
      await Deno.remove(tempPath);
    } catch {
      // Ignore cleanup errors; preserve the primary failure.
    }
    throw error;
  } finally {
    try {
      input.close();
    } catch {
      // The readable stream may have already closed the underlying file.
    }
  }
}

export async function encryptFile(
  inputPath: string,
  outputPath: string,
  recipientIdentity: unknown,
  trustedFingerprint: string,
  options: FileOptions = {},
): Promise<void> {
  await transformFile(
    inputPath,
    outputPath,
    options.force === true,
    options.maxInputBytes,
    (source, destination) =>
      encryptStream(
        source,
        destination,
        recipientIdentity,
        trustedFingerprint,
        { chunkSize: options.chunkSize },
      ),
  );
}

export async function decryptFile(
  inputPath: string,
  outputPath: string,
  kemPrivateKey: Uint8Array,
  expectedFingerprint?: string,
  options: Pick<FileOptions, "force" | "maxInputBytes"> = {},
): Promise<void> {
  await transformFile(
    inputPath,
    outputPath,
    options.force === true,
    options.maxInputBytes,
    (source, destination) =>
      decryptStream(
        source,
        destination,
        kemPrivateKey,
        expectedFingerprint,
      ),
  );
}
