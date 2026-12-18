import type { McpConfiguration } from "./config.ts";

function normalizeForComparison(path: string): string {
  const normalized = path.replaceAll("\\", "/").replace(/\/+$/, "");
  return Deno.build.os === "windows" ? normalized.toLowerCase() : normalized;
}

function isWithinDirectory(directory: string, candidate: string): boolean {
  const base = normalizeForComparison(directory);
  const target = normalizeForComparison(candidate);
  return target === base || target.startsWith(`${base}/`);
}

function assertFileMode(config: McpConfiguration): void {
  if (config.filesystemMode === "bytes") {
    throw new Error(
      "This MCP server is in bytes mode; configure allowlist or unrestricted file mode to use paths",
    );
  }
}

export async function assertAllowedExistingPath(
  config: McpConfiguration,
  path: string,
): Promise<string> {
  assertFileMode(config);
  if (config.filesystemMode === "unrestricted") return path;
  const realPath = await Deno.realPath(path);
  const allowed = await Promise.all(
    config.allowedDirectories.map((directory) => Deno.realPath(directory)),
  );
  if (!allowed.some((directory) => isWithinDirectory(directory, realPath))) {
    throw new Error("Requested path is outside the configured MCP allowlist");
  }
  return realPath;
}

export async function assertAllowedOutputPath(
  config: McpConfiguration,
  path: string,
): Promise<void> {
  assertFileMode(config);
  if (config.filesystemMode === "unrestricted") return;

  const normalized = path.replaceAll("\\", "/");
  const separator = normalized.lastIndexOf("/");
  const parentPath = separator < 0
    ? "."
    : normalized.slice(0, separator) || "/";
  const basename = normalized.slice(separator + 1);
  if (!basename || basename === "." || basename === "..") {
    throw new TypeError("Output path must name a file");
  }
  const realParent = await Deno.realPath(parentPath);
  const prospectivePath = `${realParent}/${basename}`;
  const allowed = await Promise.all(
    config.allowedDirectories.map((directory) => Deno.realPath(directory)),
  );
  if (
    !allowed.some((directory) => isWithinDirectory(directory, prospectivePath))
  ) {
    throw new Error(
      "Requested output path is outside the configured MCP allowlist",
    );
  }
  try {
    const existingRealPath = await Deno.realPath(path);
    if (
      !allowed.some((directory) =>
        isWithinDirectory(directory, existingRealPath)
      )
    ) {
      throw new Error(
        "Requested output resolves outside the configured MCP allowlist",
      );
    }
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
  }
}

export async function assertAllowedDirectory(
  config: McpConfiguration,
  path: string,
): Promise<string> {
  assertFileMode(config);
  if (config.filesystemMode === "unrestricted") return path;
  const realPath = await Deno.realPath(path);
  const stat = await Deno.stat(realPath);
  if (!stat.isDirectory) {
    throw new TypeError("Key output location must be an existing directory");
  }
  const allowed = await Promise.all(
    config.allowedDirectories.map((directory) => Deno.realPath(directory)),
  );
  if (!allowed.some((directory) => isWithinDirectory(directory, realPath))) {
    throw new Error(
      "Requested key directory is outside the configured MCP allowlist",
    );
  }
  return realPath;
}

export async function assertFileSize(
  config: McpConfiguration,
  path: string,
): Promise<void> {
  const stat = await Deno.stat(path);
  if (!stat.isFile) {
    throw new TypeError("MCP file input must be a regular file");
  }
  if (stat.size > config.maxFileBytes) {
    throw new RangeError(
      `File exceeds configured MCP limit of ${config.maxFileBytes} bytes`,
    );
  }
}
