export interface Metric {
  covered: number;
  total: number;
}

export interface CoverageRecord {
  path: string;
  lines: Metric;
  branches: Metric;
  functions: Metric;
}

export interface CoverageSummary {
  records: CoverageRecord[];
  missing: string[];
  totals: Omit<CoverageRecord, "path">;
}

export function isApplicationModule(path: string): boolean {
  return path.startsWith("src/") && !path.startsWith("src/vendor/") &&
    path.endsWith(".ts") && !path.endsWith(".d.ts");
}

export function parseLcov(text: string, root: string): CoverageRecord[] {
  const records: CoverageRecord[] = [];
  const seen = new Set<string>();
  const prefix = `${root.replaceAll("\\", "/").replace(/\/$/, "")}/`;
  for (const block of text.split("end_of_record")) {
    const source = /^SF:(.+)$/m.exec(block)?.[1].trim();
    if (!source) continue;
    const full = source.startsWith("file:")
      ? decodeURIComponent(new URL(source).pathname)
      : source.replaceAll("\\", "/");
    const path = full.startsWith(prefix) ? full.slice(prefix.length) : full;
    if (!isApplicationModule(path)) continue;
    if (seen.has(path)) throw new Error(`Duplicate coverage record: ${path}`);
    seen.add(path);
    const metric = (hit: string, found: string): Metric => {
      const count = (key: string): number => {
        const raw = new RegExp(`^${key}:(\\d+)$`, "m").exec(block)?.[1];
        const value = raw === undefined ? NaN : Number(raw);
        if (!Number.isSafeInteger(value) || value < 0) {
          throw new Error(`Invalid or missing ${key} for ${path}`);
        }
        return value;
      };
      const covered = count(hit);
      const total = count(found);
      if (covered > total) {
        throw new Error(`Invalid ${hit}/${found} for ${path}`);
      }
      return { covered, total };
    };
    records.push({
      path,
      lines: metric("LH", "LF"),
      branches: metric("BRH", "BRF"),
      functions: metric("FNH", "FNF"),
    });
  }
  return records.sort((a, b) => a.path.localeCompare(b.path));
}

export function percentage(metric: Metric): number {
  return metric.total === 0 ? 100 : 100 * metric.covered / metric.total;
}

export function summarizeCoverage(
  records: CoverageRecord[],
  modules: string[],
): CoverageSummary {
  const measured = new Map(records.map((record) => [record.path, record]));
  const totals = {
    lines: { covered: 0, total: 0 },
    branches: { covered: 0, total: 0 },
    functions: { covered: 0, total: 0 },
  };
  const included = records.filter((record) => modules.includes(record.path));
  for (const record of included) {
    for (const name of ["lines", "branches", "functions"] as const) {
      totals[name].covered += record[name].covered;
      totals[name].total += record[name].total;
    }
  }
  return {
    records: included,
    missing: modules.filter((path) => !measured.has(path)).sort(),
    totals,
  };
}

export function coverageFailures(
  summary: CoverageSummary,
  minimum: { lines: number; branches: number; functions: number },
): string[] {
  const failures = summary.missing.map((path) => `No coverage record: ${path}`);
  if (summary.records.length === 0) {
    failures.push("No application coverage records");
  }
  for (const name of ["lines", "branches", "functions"] as const) {
    if (percentage(summary.totals[name]) < minimum[name]) {
      failures.push(`${name} coverage is below ${minimum[name]}%`);
    }
  }
  return failures;
}

export async function applicationModules(root: string): Promise<string[]> {
  const modules: string[] = [];
  async function visit(path: string): Promise<void> {
    for await (const entry of Deno.readDir(`${root}/${path}`)) {
      const child = `${path}/${entry.name}`;
      if (child === "src/vendor") continue;
      if (entry.isDirectory) await visit(child);
      else if (entry.isFile && isApplicationModule(child)) modules.push(child);
    }
  }
  await visit("src");
  return modules.sort();
}

if (import.meta.main) {
  const root = decodeURIComponent(new URL("../", import.meta.url).pathname)
    .replace(/\/$/, "");
  const directory = Deno.args.find((arg) => !arg.startsWith("--")) ??
    "coverage";
  const records = parseLcov(
    await Deno.readTextFile(`${directory}/lcov.info`),
    root,
  );
  const modules = await applicationModules(root);
  const summary = summarizeCoverage(records, modules);
  const thresholds = { lines: 90, branches: 85, functions: 90 };
  const rate = (metric: Metric) =>
    `${percentage(metric).toFixed(1)}% (${metric.covered}/${metric.total})`;
  const rows = modules.map((path) => {
    const record = summary.records.find((record) => record.path === path);
    return record
      ? `| ${path} | ${rate(record.lines)} | ${rate(record.branches)} | ${
        rate(record.functions)
      } |`
      : `| ${path} | NO RECORD — unexecuted gap (0%) | NO RECORD | NO RECORD |`;
  });
  const markdown = [
    "# Application-source coverage",
    "",
    "Vendored code, tests, helpers and reporting scripts are excluded. Every non-vendored source module is inventoried. Missing records are explicit gaps and fail the gate; executable denominators cannot be inferred for those modules, so totals describe measured modules only.",
    "",
    "| Module | Lines | Branches | Functions |",
    "| --- | --- | --- | --- |",
    ...rows,
    `| Measured total | ${rate(summary.totals.lines)} | ${
      rate(summary.totals.branches)
    } | ${rate(summary.totals.functions)} |`,
    "",
    `Coverage records: ${summary.records.length}/${modules.length}; missing: ${summary.missing.length}.`,
    "Gate: all modules must have records; lines ≥90%, branches ≥85%, functions ≥90%.",
    "",
  ].join("\n");
  console.log(markdown);
  await Deno.writeTextFile(`${directory}/summary.md`, markdown);
  await Deno.writeTextFile(
    `${directory}/summary.json`,
    `${JSON.stringify({ ...summary, thresholds }, null, 2)}\n`,
  );
  const failures = coverageFailures(summary, thresholds);
  if (Deno.args.includes("--check") && failures.length > 0) {
    throw new Error(failures.join("\n"));
  }
}
