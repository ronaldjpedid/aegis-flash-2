import type { FlashIdentityMaterial, FlashIdentityPublic } from "./identity.ts";

function joinPath(directory: string, name: string): string {
  const separator = directory.endsWith("/") || directory.endsWith("\\")
    ? ""
    : "/";
  return `${directory}${separator}${name}`;
}

function randomHex(bytes: number): string {
  return Array.from(
    crypto.getRandomValues(new Uint8Array(bytes)),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
}

async function writeTemporaryFile(
  path: string,
  contents: Uint8Array,
  mode: number,
): Promise<string> {
  const temporary = `${path}.aegis-${randomHex(8)}.tmp`;
  const file = await Deno.open(temporary, {
    write: true,
    createNew: true,
    mode,
  });
  try {
    let offset = 0;
    while (offset < contents.length) {
      const written = await file.write(contents.subarray(offset));
      if (written === 0) throw new Error("Failed to write key material");
      offset += written;
    }
    await file.sync();
  } catch (error) {
    file.close();
    try {
      await Deno.remove(temporary);
    } catch {
      // Preserve the original write error.
    }
    throw error;
  }
  file.close();
  return temporary;
}

async function removeIfExists(path: string): Promise<void> {
  try {
    await Deno.remove(path);
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
  }
}

export interface SavedFlashIdentity {
  publicIdentityPath: string;
  kemPrivateKeyPath: string;
  signingPrivateKeyPath: string;
}

export async function saveFlashIdentity(
  directory: string,
  material: FlashIdentityMaterial,
): Promise<SavedFlashIdentity> {
  if (!directory) throw new TypeError("Output directory is required");
  await Deno.mkdir(directory, { recursive: true, mode: 0o700 });
  const directoryInfo = await Deno.stat(directory);
  if (!directoryInfo.isDirectory) {
    throw new Error("Key output path is not a directory");
  }
  if (Deno.build.os !== "windows") await Deno.chmod(directory, 0o700);

  const paths = {
    publicIdentityPath: joinPath(directory, "identity.public.json"),
    kemPrivateKeyPath: joinPath(directory, "identity.kem.private"),
    signingPrivateKeyPath: joinPath(directory, "identity.sign.private"),
  };
  for (const path of Object.values(paths)) {
    try {
      await Deno.lstat(path);
      throw new Error(`Refusing to overwrite existing key file: ${path}`);
    } catch (error) {
      if (!(error instanceof Deno.errors.NotFound)) throw error;
    }
  }

  const contents: Array<{ path: string; bytes: Uint8Array; mode: number }> = [
    {
      path: paths.publicIdentityPath,
      bytes: new TextEncoder().encode(
        `${JSON.stringify(material.publicIdentity, null, 2)}\n`,
      ),
      mode: 0o644,
    },
    {
      path: paths.kemPrivateKeyPath,
      bytes: material.kemPrivateKey,
      mode: 0o600,
    },
    {
      path: paths.signingPrivateKeyPath,
      bytes: material.signingPrivateKey,
      mode: 0o600,
    },
  ];
  const temporaries: string[] = [];
  const committed: string[] = [];
  try {
    for (const item of contents) {
      temporaries.push(
        await writeTemporaryFile(item.path, item.bytes, item.mode),
      );
    }
    for (let index = 0; index < contents.length; index++) {
      await Deno.link(temporaries[index], contents[index].path);
      committed.push(contents[index].path);
      await Deno.remove(temporaries[index]);
    }
  } catch (error) {
    for (const path of committed) {
      await removeIfExists(path).catch(() => undefined);
    }
    for (const path of temporaries) {
      await removeIfExists(path).catch(() => undefined);
    }
    throw error;
  }
  return paths;
}

export async function readPublicIdentity(
  path: string,
): Promise<FlashIdentityPublic> {
  const text = await Deno.readTextFile(path);
  try {
    return JSON.parse(text) as FlashIdentityPublic;
  } catch {
    throw new TypeError(`Public identity file is not valid JSON: ${path}`);
  }
}

export async function readPrivateKey(
  path: string,
  expectedLength: number,
): Promise<Uint8Array> {
  const key = await Deno.readFile(path);
  if (key.length !== expectedLength) {
    key.fill(0);
    throw new TypeError(
      `Private key file must contain exactly ${expectedLength} bytes`,
    );
  }
  return key;
}
