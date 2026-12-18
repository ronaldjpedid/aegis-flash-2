import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { loadMcpConfiguration } from "./config.ts";
import { createAegisMcpServer } from "./server.ts";

const config = loadMcpConfiguration();
const handle = serveStdio(() => createAegisMcpServer(config));
console.error(
  `AEGIS Flash MCP server ready over stdio (${config.filesystemMode} mode)`,
);

Deno.addSignalListener("SIGINT", () => {
  void handle.close();
});
