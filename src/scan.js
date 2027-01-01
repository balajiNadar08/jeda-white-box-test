import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { surveyRepo, languageOf } from "./detect.js";
import { runInSandbox, TOOLS, runOsv, parseOsv } from "./tools.js";
import {
  dedupe,
  groupFindings,
  markTestFiles,
  summarize,
  SEVERITIES,
} from "./schema.js";
import { generateTests } from "./testgen.js";

const execFileP = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const GITHUB_RE =
  /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/;

export const makeScanId = () =>
  new Date().toISOString().replace(/[:.]/g, "-") +
  "-" +
  crypto.randomBytes(3).toString("hex");

// Bandit rules about hardcoded passwords. Their source line contains the secret,
// so we never copy it into the report.
const NO_SNIPPET = new Set(["B105", "B106", "B107"]);

// NEW: one sentence about manifests that have no lockfile next to them.
const lockNote = (missing) =>
  missing.length
    ? `No lockfile next to ${missing
        .slice(0, 5)
        .map((m) => `${m.manifest} (needs ${m.needs})`)
        .join(
          ", ",
        )}${missing.length > 5 ? `, +${missing.length - 5} more` : ""}; dependencies declared there may not have been checked.`
    : "";

async function attachSnippets(findings, repoDir) {
  const cache = new Map();
  for (const f of findings) {
    f.language = languageOf(f.file);
    // Never copy source lines for dependency or secret findings, or for password rules
    if (
      f.category === "dependency" ||
      f.category === "secret" ||
      NO_SNIPPET.has(f.ruleId)
    )
      continue;
    const abs = path.resolve(repoDir, f.file);
    if (!abs.startsWith(repoDir + path.sep)) continue; // never read outside the repo
    try {
      if (!cache.has(abs))
        cache.set(abs, (await fs.readFile(abs, "utf8")).split(/\r?\n/));
      f.snippet = (cache.get(abs)[f.line - 1] ?? "").trim().slice(0, 200);
    } catch {
      /* file unreadable, leave snippet empty */
    }
  }
}

export async function runScan(
  target,
  {
    scanId = makeScanId(),
    allowLocal = false,
    tests: withTests = false,
    onProgress = () => {},
  } = {},
) {
  const isGithub = GITHUB_RE.test(target);
  if (!isGithub && !allowLocal)
    throw new Error("Only public GitHub repository URLs are supported");

  const startedAt = Date.now();
  const outDir = path.join(ROOT, "out", scanId);
  const workDir = path.join(ROOT, "work", scanId);
  await fs.mkdir(outDir, { recursive: true });

  let repoDir;
  let source;
  try {
    if (isGithub) {
      repoDir = path.join(workDir, "repo");
      await fs.mkdir(workDir, { recursive: true });
      onProgress(`Cloning ${target}`);
      await execFileP(
        "git",
        [
          "clone",
          "--depth",
          "1",
          "--single-branch",
          "--no-tags",
          "--",
          target,
          repoDir,
        ],
        { timeout: 120_000, env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } },
      );
      source = { type: "github", url: target };
    } else {
      repoDir = path.resolve(target);
      if (!(await fs.stat(repoDir)).isDirectory())
        throw new Error("Not a folder: " + repoDir);
      source = { type: "local", path: repoDir };
    }

    onProgress("Detecting languages");
    // CHANGED: one walk gives languages, unsupported-language counts and missing lockfiles
    const { languages, unsupported, missingLockfiles } =
      await surveyRepo(repoDir);

    const toolsRun = [];
    let findings = [];
    for (const tool of TOOLS) {
      // An empty "needs" list means the tool always runs (e.g. gitleaks)
      if (tool.needs.length && !tool.needs.some((l) => languages[l])) {
        toolsRun.push({
          tool: tool.name,
          status: "skipped",
          reason: `no ${tool.needs.join("/")} files`,
        });
        continue;
      }
      onProgress(`Running ${tool.name}`);
      const t0 = Date.now();
      const res = await runInSandbox({
        repoDir,
        rulesDir: path.join(ROOT, "rules"),
        outDir,
        command: tool.command,
        timeoutMs: tool.timeoutMs, // NEW: optional per-tool limit (undefined = default 300 s)
      });
      const entry = { tool: tool.name };
      try {
        const raw = await fs.readFile(path.join(outDir, tool.outFile), "utf8");
        const parsed = tool.parse(raw);
        const found = Array.isArray(parsed) ? parsed : parsed.findings;
        findings.push(...found);
        // CHANGED: a tool killed by its time limit may leave a half-written output file.
        // Never report that as a normal, complete run.
        entry.status = res.killed ? "partial" : "ok";
        entry.count = found.length;
        if (res.killed)
          entry.notes =
            "Timed out; results are incomplete (later files were not scanned).";
        else if (parsed.notes) entry.notes = parsed.notes;
        // Raw tool output can contain source lines (and so secrets).
        // Once parsed, we keep only the processed report.
        await fs.rm(path.join(outDir, tool.outFile), { force: true });
      } catch (e) {
        entry.status = res.killed ? "timeout" : "failed";
        entry.error = (res.stderr || e.message).slice(0, 500);
      }
      entry.ms = Date.now() - t0;
      toolsRun.push(entry);
    }

    // ---- SCA (needs network, so it runs outside the no-network sandbox) ----
    {
      onProgress("Running osv-scanner");
      const t0 = Date.now();
      const entry = { tool: "osv-scanner" };
      const lockMsg = lockNote(missingLockfiles); // NEW
      const res = await runOsv({ repoDir, outDir });
      try {
        const raw = await fs.readFile(path.join(outDir, "osv.json"), "utf8");
        if (!raw.trim()) throw new Error("empty output");
        const found = parseOsv(raw);
        findings.push(...found);
        entry.status = "ok";
        entry.count = found.length;
        if (lockMsg) entry.notes = lockMsg; // NEW
      } catch (e) {
        let err = "";
        try {
          err = await fs.readFile(path.join(outDir, "osv.err"), "utf8");
        } catch {}
        if (/no package sources found/i.test(err)) {
          entry.status = "skipped";
          entry.reason =
            "no dependency manifests or lockfiles found" +
            (lockMsg ? ". " + lockMsg : ""); // CHANGED
        } else {
          entry.status = res.killed ? "timeout" : "failed";
          entry.error = (err || e.message).slice(0, 500);
        }
      }
      entry.ms = Date.now() - t0;
      toolsRun.push(entry);
    }

    onProgress("Processing results");
    findings = dedupe(findings);
    markTestFiles(findings);
    findings = groupFindings(findings);
    await attachSnippets(findings, repoDir);
    findings.sort(
      (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity),
    );

    // ---- AI test generation (Python only for now) ----
    let tests = null;
    if (withTests && languages.python) {
      onProgress("Generating unit tests");
      try {
        tests = await generateTests({
          repoDir,
          rulesDir: path.join(ROOT, "rules"),
          outDir,
          findings,
          onProgress,
        });
      } catch (e) {
        tests = { status: "failed", reason: e.message };
      }
    }

    const report = {
      scanId,
      source,
      languages,
      unsupported, // NEW: source files in languages we have no analyzer for, e.g. { php: 5 }
      missingLockfiles, // NEW: manifests with no lockfile next to them
      toolsRun,
      summary: summarize(findings),
      durationMs: Date.now() - startedAt,
      findings,
      tests,
    };
    await fs.writeFile(
      path.join(outDir, "report.json"),
      JSON.stringify(report, null, 2),
    );
    return report;
  } finally {
    if (isGithub) {
      await fs
        .rm(workDir, { recursive: true, force: true, maxRetries: 3 })
        .catch(() => {});
    }
  }
}

// ---------------- CLI: node src/scan.js <github-url | local-folder> [--tests] ----------------
const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const args = process.argv.slice(2);
  const target = args.find((a) => !a.startsWith("--"));
  if (!target) {
    console.error(
      "Usage: node src/scan.js <github-url | local-folder> [--tests]",
    );
    process.exit(1);
  }
  runScan(target, {
    allowLocal: true,
    tests: args.includes("--tests"),
    onProgress: (s) => console.log(s + " ..."),
  })
    .then((report) => {
      console.log("\nLanguages:", report.languages);
      if (Object.keys(report.unsupported).length)
        console.log("NOT analyzed (no analyzer yet):", report.unsupported);
      console.log("\nTools:");
      console.table(report.toolsRun);
      console.log("Findings:");
      console.table(
        report.findings.map((f) => ({
          sev: f.severity,
          tool: f.tools.join("+"),
          file: f.file,
          line: f.line,
          rule: f.ruleId,
        })),
      );
      console.log("Summary:", report.summary);
      if (report.tests) {
        console.log(
          "\nGenerated tests:",
          report.tests.status,
          report.tests.reason ?? "",
        );
        if (report.tests.summary) console.log(report.tests.summary);
        console.table(
          (report.tests.functions ?? []).map((f) => ({
            function: f.name,
            file: f.file,
            status: f.status,
            tests: `${f.testsPassed}/${f.testsTotal}`,
            tries: f.attempts,
            cov: f.coverage ? f.coverage.percent + "%" : "-",
          })),
        );
      }
      console.log(
        "Report:",
        path.join(ROOT, "out", report.scanId, "report.json"),
      );
    })
    .catch((e) => {
      console.error("Scan failed:", e.message);
      process.exit(1);
    });
}
