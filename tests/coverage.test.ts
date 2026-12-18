import {
  applicationModules,
  coverageFailures,
  parseLcov,
  percentage,
  summarizeCoverage,
} from "../scripts/coverage.ts";
import { assert, assertEquals, assertRejects } from "./helpers.ts";

function record(path: string, hit = 1, total = 1): string {
  return `SF:${path}\nLH:${hit}\nLF:${total}\nBRH:${hit}\nBRF:${total}\nFNH:${hit}\nFNF:${total}\nend_of_record\n`;
}

Deno.test("coverage excludes vendor/helpers and weights covered totals rather than averaging percentages", () => {
  const records = parseLcov(
    record("/project/src/a.ts") + record("/project/src/b.ts", 0, 9) +
      record("/project/src/vendor/pqclean.ts") +
      record("/project/tests/helpers.ts") +
      record("/project/scripts/coverage.ts"),
    "/project",
  );
  assertEquals(records.map((item) => item.path).join(","), "src/a.ts,src/b.ts");
  const summary = summarizeCoverage(records, ["src/a.ts", "src/b.ts"]);
  for (const metric of Object.values(summary.totals)) {
    assertEquals(metric.covered, 1);
    assertEquals(metric.total, 10);
    assertEquals(percentage(metric), 10);
  }
  assertEquals(
    coverageFailures(summary, { lines: 11, branches: 11, functions: 11 })
      .length,
    3,
  );
  assertEquals(percentage({ covered: 0, total: 0 }), 100);
});

Deno.test("coverage inventories wholly unexecuted modules and fails even when measured coverage is 100%", async () => {
  const root = await Deno.makeTempDir({ prefix: "aegis-coverage-inventory-" });
  try {
    await Deno.mkdir(`${root}/src/mcp`, { recursive: true });
    await Deno.mkdir(`${root}/src/vendor`);
    for (
      const path of [
        "src/a.ts",
        "src/mcp/stdio.ts",
        "src/vendor/ignored.ts",
        "src/types.d.ts",
      ]
    ) await Deno.writeTextFile(`${root}/${path}`, "// fixture\n");
    const modules = await applicationModules(root);
    assertEquals(modules.join(","), "src/a.ts,src/mcp/stdio.ts");
    const summary = summarizeCoverage(
      parseLcov(record(`${root}/src/a.ts`), root),
      modules,
    );
    assertEquals(percentage(summary.totals.lines), 100);
    assertEquals(summary.missing.join(","), "src/mcp/stdio.ts");
    assertEquals(
      coverageFailures(summary, { lines: 90, branches: 85, functions: 90 })
        .join("\n"),
      "No coverage record: src/mcp/stdio.ts",
    );
    assert(
      coverageFailures(summarizeCoverage([], modules), {
        lines: 0,
        branches: 0,
        functions: 0,
      }).includes("No application coverage records"),
      "Empty coverage silently passed",
    );
  } finally {
    await Deno.remove(root, { recursive: true });
  }
});

Deno.test("coverage fails closed for corrupt, incomplete or duplicate application records", async () => {
  for (
    const text of [
      record("/project/src/a.ts").replace("LF:1\n", ""),
      record("/project/src/a.ts", 2, 1),
      record("/project/src/a.ts", -1, 1),
      record("/project/src/a.ts") + record("/project/src/a.ts"),
    ]
  ) await assertRejects(() => Promise.resolve(parseLcov(text, "/project")));
  const windows = parseLcov(record("C:\\project\\src\\a.ts"), "C:\\project");
  assertEquals(windows[0].path, "src/a.ts");
  assertEquals(
    parseLcov(record("file:///project/src/a.ts"), "/project")[0].path,
    "src/a.ts",
  );
});
