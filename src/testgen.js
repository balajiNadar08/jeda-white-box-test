import fs from "node:fs/promises";
import path from "node:path";
import { runInSandbox } from "./tools.js";
import { SEVERITIES } from "./schema.js";

const OLLAMA_URL = process.env.OLLAMA_URL ?? "http://127.0.0.1:11434";
const MODEL = process.env.JEDA_MODEL ?? "qwen2.5-coder:3b";
const MAX_FUNCTIONS = Number(process.env.JEDA_TESTGEN_MAX ?? 16);
const MAX_ATTEMPTS = 3; // first try + 2 repairs
const MAX_FUNCTION_LINES = 60;
const BUDGET_MS = 8 * 60 * 1000;

// Files with a finding at this severity (or worse) never get generated tests.
// Change to "high" to be stricter.
export const SKIP_SEVERITY = "critical";

const FENCE = "\u0060".repeat(3); // three backticks
const SYSTEM =
  "You write pytest unit tests. Reply with ONLY Python code in one fenced python code block. No explanations.";

const pct = (a, b) => (b ? Math.round((a / b) * 100) : null);

async function modelReady() {
  try {
    const r = await fetch(`${OLLAMA_URL}/api/tags`, {
      signal: AbortSignal.timeout(3000),
    });
    const j = await r.json();
    const ok = (j.models ?? []).some(
      (m) =>
        m.name === MODEL || m.model === MODEL || m.name === `${MODEL}:latest`,
    );
    return ok
      ? { ok: true }
      : {
          ok: false,
          reason: `model ${MODEL} is not installed (run: ollama pull ${MODEL})`,
        };
  } catch {
    return {
      ok: false,
      reason: "the local model server (Ollama) is not running",
    };
  }
}

async function chat(messages) {
  const r = await fetch(`${OLLAMA_URL}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: MODEL,
      messages,
      stream: false,
      keep_alive: "10m",
      options: { temperature: 0.2, num_ctx: 4096, num_predict: 900 },
    }),
    signal: AbortSignal.timeout(180_000),
  });
  if (!r.ok) throw new Error(`Ollama returned ${r.status}`);
  const j = await r.json();
  return j.message?.content ?? "";
}

function extractCode(text) {
  const m = text.match(
    new RegExp(FENCE + "(?:python|py)?[ \\t]*\\r?\\n([\\s\\S]*?)" + FENCE, "i"),
  );
  const raw = m
    ? m[1]
    : text.replace(new RegExp(FENCE + "(?:python|py)?", "gi"), "");
  return raw.trim();
}

function ensureImport(code, fn) {
  const mod = fn.module.replace(/\./g, "\\.");
  const hasImport =
    new RegExp(`from\\s+${mod}\\s+import[^\\n]*\\b${fn.name}\\b`).test(code) ||
    new RegExp(`import\\s+${mod}\\b`).test(code);
  let out = hasImport ? code : `from ${fn.module} import ${fn.name}\n${code}`;
  if (/\bpytest\./.test(out) && !/^\s*import\s+pytest\b/m.test(out))
    out = "import pytest\n" + out;
  return out;
}

function checkTest(code, fn) {
  if (!/\bdef\s+test_\w+/.test(code)) return "the file has no test_ functions";
  if (new RegExp(`\\bdef\\s+${fn.name}\\s*\\(`).test(code))
    return `the file redefines ${fn.name}; it must import it instead`;
  if (
    /\b(import|from)\s+(subprocess|socket|ctypes|shutil|requests|urllib)\b/.test(
      code,
    )
  )
    return "the test code uses a forbidden module";
  return null;
}

function promptFor(fn) {
  return [
    `Write pytest tests for the function "${fn.name}" from the module "${fn.module}".`,
    "",
    "Rules:",
    `- The first line of the file must be: from ${fn.module} import ${fn.name}`,
    "- Never define or copy the function. Import it.",
    "- Write 4 to 8 short test functions named test_<behavior>, each checking ONE behavior.",
    "- Cover normal input, boundary values, and any exception the code raises (use pytest.raises).",
    "- Add: import pytest, if you use it.",
    "- Use plain values only. No mocks, no files, no network.",
    "- Work out expected values by reading the code.",
    "",
    `Function (lines ${fn.lineno}-${fn.end_lineno} of ${fn.file}):`,
    FENCE + "python",
    fn.source,
    FENCE,
  ].join("\n");
}

function repairText(a) {
  const bad = a.tests
    .filter((t) => t.status !== "passed")
    .map((t) => `- ${t.name}: ${t.message}`)
    .join("\n");
  return (
    `Running those tests gave:\n${(bad || a.tail).slice(0, 1500)}\n\n` +
    "Fix the test file and output the FULL corrected file. For an AssertionError, " +
    "re-read the function and change the expected value only if you misread the code. " +
    "Do not define the function; import it."
  );
}

async function runAttempt(ctx, id, fn, select = null) {
  const command = [
    "python",
    "/opt/jeda/run_test.py",
    `/out/gen/tests/${id}.py`,
    fn.file,
    `/out/gen/results/${id}.json`,
  ];
  if (select) {
    await fs.mkdir(path.join(ctx.genDir, "select"), { recursive: true });
    await fs.writeFile(
      path.join(ctx.genDir, "select", `${id}.json`),
      JSON.stringify(select),
    );
    command.push(`/out/gen/select/${id}.json`);
  }
  await runInSandbox({
    repoDir: ctx.repoDir,
    rulesDir: ctx.rulesDir,
    outDir: ctx.outDir,
    command,
    timeoutMs: 120_000,
  });
  try {
    const r = JSON.parse(
      await fs.readFile(path.join(ctx.genDir, "results", `${id}.json`), "utf8"),
    );
    const passedIds = r.tests
      .filter((t) => t.status === "passed")
      .map((t) => t.id);
    return {
      total: r.tests.length,
      passed: passedIds.length,
      passedIds,
      tests: r.tests.slice(0, 20),
      cov: r.coverage,
      tail: r.output_tail ?? "",
    };
  } catch {
    return {
      total: 0,
      passed: 0,
      passedIds: [],
      tests: [],
      cov: null,
      tail: "the test run crashed or timed out",
    };
  }
}

async function testOne(fn, idx, ctx) {
  const sys = { role: "system", content: SYSTEM };
  const user = { role: "user", content: promptFor(fn) };
  let best = null;
  let attempts = 0;
  let lastError = null;
  let lastCode = "";
  let feedback = "";

  for (let a = 0; a < MAX_ATTEMPTS; a++) {
    attempts = a + 1;
    const msgs =
      a === 0
        ? [sys, user]
        : [
            sys,
            user,
            {
              role: "assistant",
              content: `${FENCE}python\n${lastCode}\n${FENCE}`,
            },
            { role: "user", content: feedback },
          ];
    let code;
    try {
      code = ensureImport(extractCode(await chat(msgs)), fn);
    } catch (e) {
      lastError = `model error: ${e.message}`;
      break;
    }
    lastCode = code;
    const problem = checkTest(code, fn);
    if (problem) {
      lastError = problem;
      feedback = `Problem: ${problem}. Output the full corrected test file.`;
      continue;
    }
    const id = `${idx}_${a}`;
    await fs.writeFile(path.join(ctx.genDir, "tests", `${id}.py`), code);
    const res = await runAttempt(ctx, id, fn);
    const attempt = { code, ...res };
    if (!best || better(attempt, best)) best = attempt;
    if (attempt.total > 0 && attempt.passed === attempt.total) break;
    feedback = repairText(attempt);
  }

  const base = {
    file: fn.file,
    name: fn.name,
    module: fn.module,
    lines: [fn.lineno, fn.end_lineno],
    attempts,
  };
  if (!best) {
    return {
      ...base,
      status: "error",
      testsPassed: 0,
      testsTotal: 0,
      tests: [],
      code: "",
      coverage: null,
      note: lastError ?? "no usable tests were produced",
      _cov: null,
    };
  }

  // Coverage comes only from tests that PASS. Failing tests still execute lines,
  // so counting them would overstate how well the code is verified.
  let cov = null;
  if (best.passed > 0) {
    if (best.passed === best.total) {
      cov = best.cov;
    } else {
      const finalId = `${idx}_final`;
      await fs.writeFile(
        path.join(ctx.genDir, "tests", `${finalId}.py`),
        best.code,
      );
      const fin = await runAttempt(ctx, finalId, fn, best.passedIds);
      cov = fin.passed === best.passed ? fin.cov : null;
    }
  }

  const status =
    best.total > 0 && best.passed === best.total
      ? "passed"
      : best.passed > 0
        ? "partial"
        : "failed";
  return {
    ...base,
    status,
    testsPassed: best.passed,
    testsTotal: best.total,
    tests: best.tests,
    code: best.code,
    coverage: fnCoverage(cov, fn),
    note: status === "passed" ? undefined : best.tail.slice(-300),
    _cov: cov,
  };
}

const better = (a, b) =>
  a.passed > b.passed || (a.passed === b.passed && a.total > b.total);

function fnCoverage(cov, fn) {
  if (!cov) return null;
  const inRange = (l) => l >= fn.lineno && l <= fn.end_lineno;
  const covered = cov.executed.filter(inRange).length;
  const total = covered + cov.missing.filter(inRange).length;
  return total ? { covered, total, percent: pct(covered, total) } : null;
}

export async function generateTests({
  repoDir,
  rulesDir,
  outDir,
  findings,
  onProgress = () => {},
}) {
  const t0 = Date.now();
  if (process.env.JEDA_TESTGEN === "0")
    return { status: "disabled", reason: "test generation is turned off" };

  const model = await modelReady();
  if (!model.ok)
    return { status: "unavailable", model: MODEL, reason: model.reason };

  const genDir = path.join(outDir, "gen");
  await fs.mkdir(path.join(genDir, "tests"), { recursive: true });
  await fs.mkdir(path.join(genDir, "results"), { recursive: true });
  const ctx = { repoDir, rulesDir, outDir, genDir };

  onProgress("Finding testable Python functions");
  await runInSandbox({
    repoDir,
    rulesDir,
    outDir,
    command: ["python", "/opt/jeda/extract.py"],
    timeoutMs: 120_000,
  });
  let extracted;
  try {
    extracted = JSON.parse(
      await fs.readFile(path.join(genDir, "functions.json"), "utf8"),
    );
  } catch {
    return {
      status: "failed",
      model: MODEL,
      reason: "could not read the Python sources",
    };
  }

  const skipped = [];
  const notes = [];
  const candidates = [];
  const blockIdx = SEVERITIES.indexOf(SKIP_SEVERITY);
  const blockedFiles = new Set(
    findings
      .filter((f) => SEVERITIES.indexOf(f.severity) <= blockIdx)
      .map((f) => String(f.file).replace(/\\/g, "/")),
  );

  for (const file of extracted.files) {
    if (file.error) {
      skipped.push({ file: file.file, reason: "could not be parsed" });
      continue;
    }
    if (!file.functions.length) continue;
    if (blockedFiles.has(file.file)) {
      skipped.push({
        file: file.file,
        reason: `contains ${SKIP_SEVERITY}-severity findings`,
      });
      continue;
    }
    if (!file.importable) {
      skipped.push({
        file: file.file,
        reason: "module name cannot be imported",
      });
      continue;
    }
    if (file.thirdParty.length) {
      skipped.push({
        file: file.file,
        reason: `imports third-party packages: ${file.thirdParty.slice(0, 4).join(", ")}`,
      });
      continue;
    }
    for (const fn of file.functions) {
      const why = fn.async
        ? "async function"
        : fn.decorated
          ? "decorated function"
          : fn.generator
            ? "generator function"
            : fn.name.startsWith("_")
              ? "private function"
              : fn.end_lineno - fn.lineno + 1 > MAX_FUNCTION_LINES
                ? `longer than ${MAX_FUNCTION_LINES} lines`
                : null;
      if (why) {
        skipped.push({ file: file.file, name: fn.name, reason: why });
        continue;
      }
      candidates.push({ ...fn, file: file.file, module: file.module });
    }
  }

  const chosen = candidates.slice(0, MAX_FUNCTIONS);
  if (candidates.length > chosen.length)
    notes.push(
      `${candidates.length - chosen.length} more functions were not attempted (limit ${MAX_FUNCTIONS} per scan)`,
    );
  if (!chosen.length) {
    return {
      status: "ok",
      model: MODEL,
      durationMs: Date.now() - t0,
      functions: [],
      files: [],
      skipped: skipped.slice(0, 100),
      skippedCount: skipped.length,
      notes,
      summary: {
        functionsTried: 0,
        passed: 0,
        partial: 0,
        failed: 0,
        error: 0,
        testsPassed: 0,
        testsTotal: 0,
        coveragePercent: null,
        filesTested: 0,
      },
      reason: "no testable Python functions found",
    };
  }

  const results = [];
  for (let i = 0; i < chosen.length; i++) {
    if (Date.now() - t0 > BUDGET_MS) {
      notes.push(
        `time budget reached after ${i} of ${chosen.length} functions`,
      );
      break;
    }
    onProgress(`Generating tests ${i + 1}/${chosen.length}: ${chosen[i].name}`);
    results.push(await testOne(chosen[i], i, ctx));
  }

  const byFile = new Map();
  for (const r of results) {
    if (!r._cov) continue;
    const e = byFile.get(r.file) ?? {
      executed: new Set(),
      statements: new Set(),
    };
    r._cov.executed.forEach((l) => {
      e.executed.add(l);
      e.statements.add(l);
    });
    r._cov.missing.forEach((l) => e.statements.add(l));
    byFile.set(r.file, e);
  }
  const files = [...byFile].map(([file, e]) => ({
    file,
    covered: e.executed.size,
    statements: e.statements.size,
    coverage: pct(e.executed.size, e.statements.size),
  }));
  const covered = files.reduce((s, f) => s + f.covered, 0);
  const statements = files.reduce((s, f) => s + f.statements, 0);
  for (const r of results) delete r._cov;

  const count = (s) => results.filter((r) => r.status === s).length;
  return {
    status: "ok",
    model: MODEL,
    durationMs: Date.now() - t0,
    summary: {
      functionsTried: results.length,
      passed: count("passed"),
      partial: count("partial"),
      failed: count("failed"),
      error: count("error"),
      testsPassed: results.reduce((s, r) => s + r.testsPassed, 0),
      testsTotal: results.reduce((s, r) => s + r.testsTotal, 0),
      coveragePercent: pct(covered, statements),
      filesTested: files.length,
    },
    files,
    functions: results,
    skipped: skipped.slice(0, 100),
    skippedCount: skipped.length,
    notes,
  };
}
