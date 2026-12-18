import { createAegisHttpHandler } from "../src/mcp/http.ts";
import type { McpConfiguration } from "../src/mcp/config.ts";
import {
  assert,
  assertBytesEqual,
  assertEquals,
  assertRejects,
} from "./helpers.ts";

function configuration(
  overrides: Partial<McpConfiguration> = {},
): McpConfiguration {
  return {
    filesystemMode: "bytes",
    allowedDirectories: [],
    allowPrivateKeyReturn: false,
    allowPlaintextReturn: false,
    maxByteArrayBytes: 1,
    maxFileBytes: 1024,
    host: "127.0.0.1",
    port: 8000,
    allowedHosts: [],
    allowedOrigins: [],
    ...overrides,
  };
}

function request(
  headers: Record<string, string> = {},
  body?: BodyInit,
  method = "POST",
) {
  return new Request("http://127.0.0.1:8000/mcp", {
    method,
    headers: { host: "127.0.0.1:8000", ...headers },
    body,
  });
}

function harness(
  config = configuration(),
  fetch = (_request: Request) => Promise.resolve(new Response("handled")),
) {
  let calls = 0;
  let closes = 0;
  const handler = createAegisHttpHandler(config, {
    fetch: (request) => {
      calls++;
      return fetch(request);
    },
    close: () => {
      closes++;
      return Promise.resolve();
    },
  });
  return { ...handler, calls: () => calls, closes: () => closes };
}

Deno.test("HTTP factory enforces remote token and host requirements without opening sockets", async (t) => {
  for (
    const [overrides, message] of [
      [{ host: "0.0.0.0" }, "requires AEGIS_MCP_TOKEN"],
      [{ host: "0.0.0.0", token: "short" }, "at least 32"],
      [
        { host: "0.0.0.0", token: "a".repeat(32) },
        "requires AEGIS_MCP_ALLOWED_HOSTS",
      ],
    ] as Array<[Partial<McpConfiguration>, string]>
  ) {
    await t.step(message, async () => {
      await assertRejects(
        () => Promise.resolve(harness(configuration(overrides))),
        message,
      );
    });
  }
  const remote = harness(
    configuration({
      host: "0.0.0.0",
      token: "a".repeat(32),
      allowedHosts: ["127.0.0.1"],
    }),
  );
  assertEquals(
    (await remote.fetch(request({ authorization: `Bearer ${"a".repeat(32)}` })))
      .status,
    200,
  );
  assertEquals(
    (await remote.fetch(
      request({
        authorization: `Bearer ${"a".repeat(32)}`,
        origin: "http://127.0.0.1",
      }),
    )).status,
    403,
  );
  assertEquals(remote.calls(), 1);
  await remote.close();
  assertEquals(remote.closes(), 1);
});

Deno.test("HTTP Host and Origin checks reject untrusted or malformed values before delegation", async (t) => {
  const handler = harness();
  for (
    const [headers, status] of [
      [{ host: "evil.invalid" }, 403],
      [{ host: "" }, 403],
      [{ host: "bad host" }, 403],
      [{ host: "localhost.evil.invalid" }, 403],
      [{ origin: "https://evil.invalid" }, 403],
      [{ origin: "null" }, 403],
      [{ origin: "not a URL" }, 403],
      [{ origin: "http://127.0.0.1:9999" }, 200],
      [{ host: "localhost:1234" }, 200],
      [{ host: "[::1]:8000", origin: "http://[::1]:4000" }, 200],
      [{}, 200],
    ] as Array<[Record<string, string>, number]>
  ) {
    await t.step(JSON.stringify(headers), async () => {
      const before = handler.calls();
      const response = await handler.fetch(request(headers));
      assertEquals(response.status, status);
      assertEquals(handler.calls() - before, status === 200 ? 1 : 0);
      if (status === 403) {
        assertEquals((await response.json()).error.code, -32000);
      }
    });
  }
  const explicit = harness(
    configuration({
      allowedHosts: ["127.0.0.1"],
      allowedOrigins: ["trusted.invalid"],
    }),
  );
  assertEquals(
    (await explicit.fetch(request({ origin: "https://trusted.invalid:443" })))
      .status,
    200,
  );
  assertEquals(
    (await explicit.fetch(request({ origin: "http://localhost" }))).status,
    403,
  );
  assertEquals(
    (await explicit.fetch(request({ host: "localhost" }))).status,
    403,
  );
  await handler.close();
  await explicit.close();
});

Deno.test("HTTP bearer authentication rejects missing, malformed, unequal and oversized tokens", async (t) => {
  const token = "test-only-secret-".repeat(3);
  const handler = harness(configuration({ token }));
  for (
    const authorization of [
      undefined,
      "",
      token,
      "Basic abc",
      "Bearer",
      "Bearer ",
      "Bearer wrong",
      `Bearer ${token}x`,
      `Bearer ${token.slice(0, -1)}`,
      `Bearer ${"a".repeat(4097)}`,
    ]
  ) {
    await t.step(
      authorization === undefined
        ? "missing"
        : `invalid authorization length ${authorization.length}`,
      async () => {
        const before = handler.calls();
        const response = await handler.fetch(
          request(authorization === undefined ? {} : { authorization }),
        );
        assertEquals(response.status, 401);
        assertEquals(response.headers.get("www-authenticate"), "Bearer");
        assertEquals(await response.text(), "Unauthorized");
        assertEquals(handler.calls(), before);
      },
    );
  }
  for (const scheme of ["Bearer", "bEaReR"]) {
    assertEquals(
      (await handler.fetch(request({ authorization: `${scheme} ${token}` })))
        .status,
      200,
    );
  }
  assertEquals(handler.calls(), 2);
  await handler.close();
});

Deno.test("HTTP rejects malformed and oversized Content-Length before invoking MCP", async (t) => {
  const handler = harness();
  const maximum = Math.ceil((1 + 1024 * 1024) * 4 / 3) + 64 * 1024;
  for (
    const length of [
      "",
      "-1",
      "1.5",
      "NaN",
      "Infinity",
      "abc",
      "0x10",
      "1e2",
      "9007199254740992",
    ]
  ) {
    await t.step(`invalid ${JSON.stringify(length)}`, async () => {
      const response = await handler.fetch(
        request({ "content-length": length }, "x"),
      );
      assertEquals(response.status, 400);
      assertEquals(await response.text(), "Invalid Content-Length header");
    });
  }
  const oversized = await handler.fetch(
    request({ "content-length": String(maximum + 1) }, "x"),
  );
  assertEquals(oversized.status, 413);
  assert(
    (await oversized.text()).includes("request-body limit"),
    "Missing body-limit reason",
  );
  assertEquals(handler.calls(), 0);
  await handler.close();
});

Deno.test("HTTP early rejections cancel unread bodies without pulling or delegating", async (t) => {
  const token = "test-only-authentication";
  const maximum = Math.ceil((1 + 1024 * 1024) * 4 / 3) + 64 * 1024;
  const cases: Array<{
    name: string;
    headers: Record<string, string>;
    status: number;
    message?: string;
  }> = [
    { name: "Host", headers: { host: "evil.invalid" }, status: 403 },
    {
      name: "Origin",
      headers: { origin: "https://evil.invalid" },
      status: 403,
    },
    ...[
      undefined,
      "Basic invalid",
      "Bearer wrong",
      `Bearer ${"x".repeat(4097)}`,
    ]
      .map((authorization, index) => {
        const headers: Record<string, string> = {};
        if (authorization !== undefined) headers.authorization = authorization;
        return {
          name: `bearer rejection ${index + 1}`,
          headers,
          status: 401,
          message: "Unauthorized",
        };
      }),
    ...["", "-1", "1.5", "0x10", "1e2", "9007199254740992"].map((length) => ({
      name: `invalid Content-Length ${JSON.stringify(length)}`,
      headers: {
        authorization: `Bearer ${token}`,
        "content-length": length,
      },
      status: 400,
      message: "Invalid Content-Length header",
    })),
    {
      name: "oversized Content-Length",
      headers: {
        authorization: `Bearer ${token}`,
        "content-length": String(maximum + 1),
      },
      status: 413,
      message: "MCP request exceeds the configured request-body limit",
    },
  ];
  for (const testCase of cases) {
    await t.step(testCase.name, async () => {
      let pulls = 0;
      let cancellations = 0;
      const source = new ReadableStream<Uint8Array>({
        pull() {
          pulls++;
        },
        cancel() {
          cancellations++;
        },
      }, { highWaterMark: 0 });
      const incoming = request(testCase.headers, source);
      const handler = harness(configuration({ token }));
      try {
        const response = await handler.fetch(incoming);
        assertEquals(response.status, testCase.status);
        if (testCase.message) {
          assertEquals(await response.text(), testCase.message);
        } else {
          assertEquals((await response.json()).error.code, -32000);
        }
        assertEquals(
          response.headers.get("www-authenticate"),
          testCase.status === 401 ? "Bearer" : null,
        );
        assertEquals(
          cancellations,
          1,
          "Unread body was not cancelled exactly once",
        );
        assertEquals(pulls, 0, "Rejected body was read instead of cancelled");
        assert(incoming.bodyUsed, "Cancellation did not disturb the body");
        assert(!incoming.body!.locked, "Rejected body retained a reader lock");
        const reader = incoming.body!.getReader();
        try {
          assert((await reader.read()).done, "Cancelled body remains readable");
        } finally {
          reader.releaseLock();
        }
        assertEquals(handler.calls(), 0);
      } finally {
        if (!incoming.body!.locked) await incoming.body!.cancel();
        await handler.close();
      }
    });
  }
});

Deno.test("HTTP cancellation failures cannot mask an early rejection", async (t) => {
  for (const asynchronous of [false, true]) {
    await t.step(
      asynchronous ? "rejected cancellation" : "thrown cancellation",
      async () => {
        let cancellations = 0;
        const failure = new Error("Injected cancellation failure");
        const incoming = request(
          {},
          new ReadableStream<Uint8Array>({
            cancel() {
              cancellations++;
              if (asynchronous) return Promise.reject(failure);
              throw failure;
            },
          }, { highWaterMark: 0 }),
        );
        const handler = harness(
          configuration({ token: "test-only-authentication" }),
        );
        try {
          const response = await handler.fetch(incoming);
          assertEquals(response.status, 401);
          assertEquals(response.headers.get("www-authenticate"), "Bearer");
          assertEquals(await response.text(), "Unauthorized");
          assertEquals(cancellations, 1);
          assertEquals(handler.calls(), 0);
          assert(!incoming.body!.locked, "Failed cancellation leaked a lock");
        } finally {
          await incoming.body!.cancel().catch(() => undefined);
          await handler.close();
        }
      },
    );
  }
});

Deno.test("HTTP early rejection preserves caller-owned locks and handles absent bodies", async () => {
  let cancellations = 0;
  const incoming = request(
    {},
    new ReadableStream<Uint8Array>({
      cancel() {
        cancellations++;
      },
    }, { highWaterMark: 0 }),
  );
  const reader = incoming.body!.getReader();
  const handler = harness(configuration({ token: "test-only-authentication" }));
  try {
    const response = await handler.fetch(incoming);
    assertEquals(response.status, 401);
    assertEquals(await response.text(), "Unauthorized");
    assertEquals(cancellations, 0, "Handler took ownership of another reader");
    assert(incoming.body!.locked, "Caller-owned lock was released");
    const bodyless = await handler.fetch(request({}, undefined, "GET"));
    assertEquals(bodyless.status, 401);
    assertEquals(bodyless.headers.get("www-authenticate"), "Bearer");
    assertEquals(await bodyless.text(), "Unauthorized");
    assertEquals(handler.calls(), 0);
  } finally {
    reader.releaseLock();
    await incoming.body!.cancel();
    await handler.close();
  }
});

Deno.test({
  name:
    "Deno HTTP cancels incomplete rejected uploads before responding on loopback",
  permissions: { net: ["127.0.0.1"] },
  async fn(t) {
    const token = "test-only-authentication";
    const maximum = Math.ceil((1 + 1024 * 1024) * 4 / 3) + 64 * 1024;
    const handler = harness(configuration({ token }));
    const observations: Array<
      { before: boolean; after: boolean; locked: boolean }
    > = [];
    const server = Deno.serve(
      { hostname: "127.0.0.1", port: 0, onListen() {} },
      async (incoming) => {
        const before = incoming.bodyUsed;
        const response = await handler.fetch(incoming);
        observations.push({
          before,
          after: incoming.bodyUsed,
          locked: incoming.body!.locked,
        });
        return response;
      },
    );
    const cases = [
      { name: "Host", headers: ["Host: evil.invalid"], status: 403 },
      {
        name: "Origin",
        headers: ["Origin: https://evil.invalid"],
        status: 403,
      },
      { name: "missing bearer", headers: [], status: 401 },
      {
        name: "malformed bearer",
        headers: ["Authorization: Basic invalid"],
        status: 401,
      },
      {
        name: "wrong bearer",
        headers: ["Authorization: Bearer wrong"],
        status: 401,
      },
      {
        name: "oversized Content-Length",
        headers: [`Authorization: Bearer ${token}`],
        status: 413,
        length: maximum + 1,
      },
    ];
    try {
      for (const testCase of cases) {
        await t.step(testCase.name, async () => {
          observations.length = 0;
          const connection = await Deno.connect({
            hostname: "127.0.0.1",
            port: server.addr.port,
          });
          const timer = setTimeout(() => connection.close(), 3000);
          try {
            const headers = [
              "POST /mcp HTTP/1.1",
              ...(testCase.name === "Host"
                ? []
                : [`Host: 127.0.0.1:${server.addr.port}`]),
              ...testCase.headers,
              `Content-Length: ${testCase.length ?? 1024}`,
              "Connection: close",
            ];
            // Deliberately send only one byte: rejection must not await the rest.
            const bytes = new TextEncoder().encode(
              `${headers.join("\r\n")}\r\n\r\nx`,
            );
            let written = 0;
            while (written < bytes.length) {
              written += await connection.write(bytes.subarray(written));
            }
            let response = "";
            const buffer = new Uint8Array(4096);
            while (!response.includes("\r\n\r\n")) {
              const size = await connection.read(buffer);
              assert(
                size !== null,
                "Connection closed before rejection headers",
              );
              response += new TextDecoder().decode(buffer.subarray(0, size));
            }
            assertEquals(Number(response.split(" ")[1]), testCase.status);
            assertEquals(observations.length, 1);
            const observed = observations[0];
            assert(
              observed !== undefined,
              "Deno did not invoke the application handler",
            );
            assertEquals(observed.before, false);
            assertEquals(
              observed.after,
              true,
              "Handler returned without cancelling the unread Deno body",
            );
            assertEquals(observed.locked, false);
            assertEquals(handler.calls(), 0);
          } finally {
            clearTimeout(timer);
            try {
              connection.close();
            } catch {
              // The deadline may already have closed this connection.
            }
          }
        });
      }
    } finally {
      await server.shutdown();
      await handler.close();
    }
  },
});

Deno.test("HTTP enforces the actual streamed body limit even with a small declared length", async (t) => {
  const maximum = Math.ceil((1 + 1024 * 1024) * 4 / 3) + 64 * 1024;
  for (const declared of [undefined, "1"]) {
    await t.step(
      declared === undefined ? "no declared length" : "lying declared length",
      async () => {
        const first = new Uint8Array(maximum).fill(11);
        const excess = Uint8Array.of(99);
        let index = 0;
        let cancelled = false;
        const source = new ReadableStream<Uint8Array>({
          pull(controller) {
            controller.enqueue(index++ === 0 ? first : excess);
          },
          cancel() {
            cancelled = true;
          },
        }, { highWaterMark: 0 });
        const incoming = request(
          declared === undefined ? {} : { "content-length": declared },
          source,
        );
        const handler = harness();
        const response = await handler.fetch(incoming);
        assertEquals(response.status, 413);
        assertEquals(handler.calls(), 0);
        assert(cancelled, "Oversized stream was not cancelled");
        assert(!incoming.body!.locked, "Body reader lock leaked");
        assert(
          first.every((byte) => byte === 0),
          "Previously buffered body was not cleared",
        );
        assert(
          excess.every((byte) => byte === 0),
          "Overflowing chunk was not cleared",
        );
        await handler.close();
      },
    );
  }
});

Deno.test("HTTP accepts an exact-limit body and clears input chunks and its aggregate on success or delegate failure", async (t) => {
  const maximum = Math.ceil((1 + 1024 * 1024) * 4 / 3) + 64 * 1024;
  for (const fail of [false, true]) {
    await t.step(
      fail ? "delegate rejection" : "exact-limit success",
      async () => {
        const first = new Uint8Array(maximum - 3).fill(13);
        const last = Uint8Array.of(7, 8, 9);
        let index = 0;
        const failure = new Error("Injected delegate failure");
        const incoming = request(
          { "content-length": String(maximum) },
          new ReadableStream<Uint8Array>({
            pull(controller) {
              if (index === 0) controller.enqueue(first);
              else if (index === 1) controller.enqueue(last);
              else controller.close();
              index++;
            },
          }, { highWaterMark: 0 }),
        );
        const clearedAggregates: Uint8Array[] = [];
        const originalFill = Uint8Array.prototype.fill;
        Uint8Array.prototype.fill = function (value, start, end) {
          if (this.length === maximum && value === 0) {
            clearedAggregates.push(this);
          }
          return originalFill.call(this, value, start, end);
        };
        const handler = harness(configuration(), async (bounded) => {
          const bytes = new Uint8Array(await bounded.arrayBuffer());
          try {
            assertEquals(bytes.length, maximum);
            assertEquals(bytes[0], 13);
            assertBytesEqual(bytes.subarray(-3), Uint8Array.of(7, 8, 9));
            if (fail) throw failure;
            return new Response("accepted");
          } finally {
            bytes.fill(0);
          }
        });
        try {
          if (fail) {
            assertEquals(
              await assertRejects(() => handler.fetch(incoming)),
              failure,
            );
          } else {assertEquals(
              await (await handler.fetch(incoming)).text(),
              "accepted",
            );}
          assert(
            first.every((byte) => byte === 0) &&
              last.every((byte) => byte === 0),
            "Source chunks were not cleared",
          );
          assert(
            clearedAggregates.length >= 2,
            "Handler aggregate was not cleared independently of the delegate copy",
          );
          for (const body of clearedAggregates) {
            assert(
              body.every((byte) => byte === 0),
              "Aggregate retains request bytes",
            );
          }
          assert(!incoming.body!.locked, "Successful body read leaked a lock");
          assertEquals(handler.calls(), 1);
        } finally {
          Uint8Array.prototype.fill = originalFill;
          await handler.close();
        }
      },
    );
  }
});

Deno.test("HTTP read failures cancel and clear already buffered chunks without masking the error", async () => {
  const chunk = Uint8Array.of(20, 21);
  let reads = 0;
  const failure = new Error("Injected body read failure");
  const incoming = request(
    {},
    new ReadableStream<Uint8Array>({
      pull(controller) {
        if (reads++ === 0) controller.enqueue(chunk);
        else controller.error(failure);
      },
    }, { highWaterMark: 0 }),
  );
  const handler = harness();
  const response = await handler.fetch(incoming);
  assertEquals(response.status, 400);
  assertEquals(await response.text(), failure.message);
  assertEquals(handler.calls(), 0);
  assert(
    chunk.every((byte) => byte === 0),
    "Buffered chunk survived read failure",
  );
  assert(!incoming.body!.locked, "Failed body read leaked a lock");
  await handler.close();
});

Deno.test("HTTP delegates bodyless requests without adding or reading a body", async () => {
  const incoming = request({}, undefined, "GET");
  const handler = harness(configuration(), (bounded) => {
    assertEquals(bounded, incoming);
    assertEquals(bounded.body, null);
    return Promise.resolve(new Response("bodyless"));
  });
  assertEquals(await (await handler.fetch(incoming)).text(), "bodyless");
  await handler.close();
});
