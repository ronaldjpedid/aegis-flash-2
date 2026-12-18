import { isLoopbackHost, loadMcpConfiguration } from "../src/mcp/config.ts";
import { assert, assertEquals, assertRejects } from "./helpers.ts";

export const MCP_ENVIRONMENT = [
  "AEGIS_MCP_FILESYSTEM_MODE",
  "AEGIS_MCP_ALLOWED_DIRS",
  "AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN",
  "AEGIS_MCP_ALLOW_PLAINTEXT_RETURN",
  "AEGIS_MCP_MAX_BYTES",
  "AEGIS_MCP_MAX_FILE_BYTES",
  "AEGIS_MCP_HOST",
  "AEGIS_MCP_PORT",
  "AEGIS_MCP_TOKEN",
  "AEGIS_MCP_ALLOWED_HOSTS",
  "AEGIS_MCP_ALLOWED_ORIGINS",
];

function withEnvironment<T>(values: Record<string, string>, run: () => T): T {
  const previous = MCP_ENVIRONMENT.map((name) => Deno.env.get(name));
  try {
    for (const name of MCP_ENVIRONMENT) Deno.env.delete(name);
    for (const [name, value] of Object.entries(values)) {
      Deno.env.set(name, value);
    }
    return run();
  } finally {
    MCP_ENVIRONMENT.forEach((name, index) => {
      const value = previous[index];
      if (value === undefined) Deno.env.delete(name);
      else Deno.env.set(name, value);
    });
  }
}

Deno.test("MCP configuration defaults deny sensitive returns and filesystem access", () => {
  withEnvironment({}, () => {
    const config = loadMcpConfiguration();
    assertEquals(config.filesystemMode, "bytes");
    assertEquals(config.allowPrivateKeyReturn, false);
    assertEquals(config.allowPlaintextReturn, false);
    assertEquals(config.maxByteArrayBytes, 16 * 1024 * 1024);
    assertEquals(config.maxFileBytes, 1024 ** 3);
    assertEquals(config.host, "127.0.0.1");
    assertEquals(config.port, 8000);
    assertEquals(config.token, undefined);
    for (
      const list of [
        config.allowedDirectories,
        config.allowedHosts,
        config.allowedOrigins,
      ]
    ) {
      assertEquals(list.length, 0);
    }
  });
});

Deno.test("MCP configuration parses explicit policies, trimmed lists and numeric boundaries", () => {
  for (
    const [bytes, files, port] of [[1, 1, 1], [
      16 * 1024 * 1024,
      1024 ** 4,
      65535,
    ]]
  ) {
    withEnvironment({
      AEGIS_MCP_FILESYSTEM_MODE: "allowlist",
      AEGIS_MCP_ALLOWED_DIRS: " /local/a, , /local/b, ",
      AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN: "true",
      AEGIS_MCP_ALLOW_PLAINTEXT_RETURN: "true",
      AEGIS_MCP_MAX_BYTES: String(bytes),
      AEGIS_MCP_MAX_FILE_BYTES: String(files),
      AEGIS_MCP_HOST: "::1",
      AEGIS_MCP_PORT: String(port),
      AEGIS_MCP_TOKEN: "test-only-token",
      AEGIS_MCP_ALLOWED_HOSTS: " localhost, 127.0.0.1, ,",
      AEGIS_MCP_ALLOWED_ORIGINS: " localhost, [::1] ",
    }, () => {
      const config = loadMcpConfiguration();
      assertEquals(config.filesystemMode, "allowlist");
      assertEquals(config.allowedDirectories.join(","), "/local/a,/local/b");
      assertEquals(config.allowedHosts.join(","), "localhost,127.0.0.1");
      assertEquals(config.allowedOrigins.join(","), "localhost,[::1]");
      assertEquals(config.allowPrivateKeyReturn, true);
      assertEquals(config.allowPlaintextReturn, true);
      assertEquals(config.maxByteArrayBytes, bytes);
      assertEquals(config.maxFileBytes, files);
      assertEquals(config.host, "::1");
      assertEquals(config.port, port);
      assertEquals(config.token, "test-only-token");
    });
  }
  withEnvironment({
    AEGIS_MCP_FILESYSTEM_MODE: "unrestricted",
    AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN: "false",
    AEGIS_MCP_ALLOW_PLAINTEXT_RETURN: "",
    AEGIS_MCP_MAX_BYTES: "",
    AEGIS_MCP_MAX_FILE_BYTES: "",
  }, () => {
    const config = loadMcpConfiguration();
    assertEquals(config.filesystemMode, "unrestricted");
    assertEquals(config.allowPrivateKeyReturn, false);
    assertEquals(config.allowPlaintextReturn, false);
    assertEquals(config.maxByteArrayBytes, 16 * 1024 * 1024);
    assertEquals(config.maxFileBytes, 1024 ** 3);
  });
});

Deno.test("MCP configuration rejects invalid booleans, limits, ports and empty allowlists", async (t) => {
  const cases: Array<[string, string, string]> = [
    ["AEGIS_MCP_FILESYSTEM_MODE", "", "must be bytes"],
    ["AEGIS_MCP_FILESYSTEM_MODE", "unsafe", "must be bytes"],
    [
      "AEGIS_MCP_FILESYSTEM_MODE",
      "allowlist",
      "requires AEGIS_MCP_ALLOWED_DIRS",
    ],
  ];
  for (
    const name of [
      "AEGIS_MCP_ALLOW_PRIVATE_KEY_RETURN",
      "AEGIS_MCP_ALLOW_PLAINTEXT_RETURN",
    ]
  ) {
    for (const value of ["TRUE", "False", "1", "yes", " true "]) {
      cases.push([name, value, "must be true or false"]);
    }
  }
  for (
    const [name, maximum] of [["AEGIS_MCP_MAX_BYTES", 16 * 1024 * 1024], [
      "AEGIS_MCP_MAX_FILE_BYTES",
      1024 ** 4,
    ]] as const
  ) {
    for (
      const value of [
        "0",
        "-1",
        "1.5",
        "NaN",
        "Infinity",
        "garbage",
        "9007199254740992",
        String(maximum + 1),
      ]
    ) cases.push([name, value, "must be an integer"]);
  }
  for (
    const value of ["", "0", "-1", "65536", "1.5", "NaN", "Infinity", "bad"]
  ) cases.push(["AEGIS_MCP_PORT", value, "must be an integer"]);
  for (const [name, value, message] of cases) {
    await t.step(`${name} rejects ${JSON.stringify(value)}`, async () => {
      await assertRejects(
        () =>
          Promise.resolve(
            withEnvironment({ [name]: value }, loadMcpConfiguration),
          ),
        message,
      );
    });
  }
  await assertRejects(
    () =>
      Promise.resolve(withEnvironment({
        AEGIS_MCP_FILESYSTEM_MODE: "allowlist",
        AEGIS_MCP_ALLOWED_DIRS: " , , ",
      }, loadMcpConfiguration)),
    "requires AEGIS_MCP_ALLOWED_DIRS",
  );
});

Deno.test({
  name:
    "MCP configuration explains denied environment permissions without exposing values",
  permissions: { env: false },
  async fn() {
    const error = await assertRejects(
      () => Promise.resolve(loadMcpConfiguration()),
      "Missing Deno environment permission for AEGIS_MCP_FILESYSTEM_MODE",
    );
    assertEquals(
      error.message,
      "Missing Deno environment permission for AEGIS_MCP_FILESYSTEM_MODE",
    );
  },
});

Deno.test("loopback classification does not mistake remote or lookalike hosts for localhost", () => {
  for (const host of ["localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"]) {
    assert(isLoopbackHost(host), "Loopback host rejected");
  }
  for (
    const host of [
      "0.0.0.0",
      "127.0.0.2",
      "localhost.evil.invalid",
      "example.invalid",
      "",
      " localhost ",
    ]
  ) assert(!isLoopbackHost(host), "Non-loopback host accepted");
});
