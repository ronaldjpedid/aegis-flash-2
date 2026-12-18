export type FilesystemMode = "bytes" | "allowlist" | "unrestricted";

export interface McpConfiguration {
  filesystemMode: FilesystemMode;
  allowedDirectories: string[];
  allowPrivateKeyReturn: boolean;
  allowPlaintextReturn: boolean;
  maxByteArrayBytes: number;
  maxFileBytes: number;
  host: string;
  port: number;
  token?: string;
  allowedHosts: string[];
  allowedOrigins: string[];
}

const DEFAULT_BYTE_LIMIT = 16 * 1024 * 1024;
const MAX_BYTE_LIMIT = 16 * 1024 * 1024;
const DEFAULT_FILE_LIMIT = 1024 * 1024 * 1024;
const MAX_FILE_LIMIT = 1024 * 1024 * 1024 * 1024;

function readEnv(name: string): string | undefined {
  try {
    return Deno.env.get(name);
  } catch (error) {
    if (
      error instanceof Deno.errors.PermissionDenied ||
      error instanceof Deno.errors.NotCapable
    ) {
      throw new Error(`Missing Deno environment permission for ${name}`);
    }
    throw error;
  }
}

function parseBoolean(name: string, defaultValue = false): boolean {
  const value = readEnv(name);
  if (value === undefined || value === "") return defaultValue;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new TypeError(`${name} must be true or false`);
}

function parseByteLimit(
  name: string,
  fallback: number,
  maximum: number,
): number {
  const raw = readEnv(name);
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    throw new RangeError(`${name} must be an integer from 1 to ${maximum}`);
  }
  return value;
}

function parseList(name: string): string[] {
  const value = readEnv(name);
  return value
    ? value.split(",").map((part) => part.trim()).filter(Boolean)
    : [];
}

export function loadMcpConfiguration(): McpConfiguration {
  const rawMode = readEnv("AEGIS_MCP_FILESYSTEM_MODE") ?? "bytes";
  if (!["bytes", "allowlist", "unrestricted"].includes(rawMode)) {
    throw new TypeError(
      "AEGIS_MCP_FILESYSTEM_MODE must be bytes, allowlist, or unrestricted",
    );
  }
  const allowedDirectories = parseList("AEGIS_MCP_ALLOWED_DIRS");
  if (rawMode === "allowlist" && allowedDirectories.length === 0) {
    throw new Error("Allowlist mode requires AEGIS_MCP_ALLOWED_DIRS");
  }

  const portText = readEnv("AEGIS_MCP_PORT");
  const port = portText === undefined ? 8000 : Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError("AEGIS_MCP_PORT must be an integer from 1 to 65535");
  }

  return {
    filesystemMode: rawMode as FilesystemMode,
    allowedDirectories,
    allowPrivateKeyReturn: parseBoolean("AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN"),
    allowPlaintextReturn: parseBoolean("AEGIS_MCP_ALLOW_PLAINTEXT_RETURN"),
    maxByteArrayBytes: parseByteLimit(
      "AEGIS_MCP_MAX_BYTES",
      DEFAULT_BYTE_LIMIT,
      MAX_BYTE_LIMIT,
    ),
    maxFileBytes: parseByteLimit(
      "AEGIS_MCP_MAX_FILE_BYTES",
      DEFAULT_FILE_LIMIT,
      MAX_FILE_LIMIT,
    ),
    host: readEnv("AEGIS_MCP_HOST") ?? "127.0.0.1",
    port,
    token: readEnv("AEGIS_MCP_TOKEN"),
    allowedHosts: parseList("AEGIS_MCP_ALLOWED_HOSTS"),
    allowedOrigins: parseList("AEGIS_MCP_ALLOWED_ORIGINS"),
  };
}

export function isLoopbackHost(host: string): boolean {
  const normalized = host.replace(/^\[|\]$/g, "").toLowerCase();
  return normalized === "localhost" || normalized === "127.0.0.1" ||
    normalized === "::1";
}
