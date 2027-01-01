import { execFile } from "node:child_process";
import crypto from "node:crypto";
import { makeFinding } from "./schema.js";

const IMAGE = "jeda-scanner";

function run(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(
      cmd,
      args,
      { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 },
      (err, stdout, stderr) => {
        resolve({
          code: err ? (err.code ?? 1) : 0,
          killed: Boolean(err?.killed),
          stdout,
          stderr,
        });
      },
    );
  });
}

// Every tool runs in a throwaway container: no network, limited CPU/RAM, code read-only.
export async function runInSandbox({
  repoDir,
  rulesDir,
  outDir,
  command,
  timeoutMs = 900_000,
}) {
  const name = `jeda-${crypto.randomBytes(4).toString("hex")}`;
  const args = [
    "run",
    "--rm",
    "--name",
    name,
    "--network",
    "none",
    "--memory",
    "1g",
    "--cpus",
    "1",
    "--pids-limit",
    "256",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--mount",
    `type=bind,source=${repoDir},target=/src,readonly`,
    "--mount",
    `type=bind,source=${rulesDir},target=/rules,readonly`,
    "--mount",
    `type=bind,source=${outDir},target=/out`,
    IMAGE,
    ...command,
  ];
  const res = await run("docker", args, timeoutMs);
  if (res.killed) await run("docker", ["rm", "-f", name], 30_000); // don't leave runaway containers
  return res;
}

const relPath = (p) => {
  let s = p.replace(/^file:\/\//, "");
  try {
    s = decodeURIComponent(s);
  } catch {
    /* keep raw */
  }
  return s.replace(/^\/?src\//, "");
};

const BANDIT_SEV = { HIGH: "high", MEDIUM: "medium", LOW: "low" };
const SARIF_SEV = {
  error: "high",
  warning: "medium",
  note: "low",
  none: "info",
};

// Rules whose message text contains the secret itself (hardcoded passwords/tokens).
const BANDIT_SECRET_RULES = new Set(["B105", "B106", "B107"]);

function parseBandit(raw) {
  const data = JSON.parse(raw);
  return (data.results ?? []).map((r) => {
    const isSecret = BANDIT_SECRET_RULES.has(r.test_id);
    const text = isSecret
      ? "Possible hardcoded password or token. The value is not stored."
      : r.issue_text;
    return makeFinding({
      tool: "bandit",
      category: isSecret ? "secret" : "sast",
      ruleId: r.test_id,
      severity: BANDIT_SEV[r.issue_severity] ?? "info",
      confidence: String(r.issue_confidence ?? "medium").toLowerCase(),
      title: text.length > 110 ? text.slice(0, 107) + "..." : text,
      message: text,
      file: relPath(r.filename),
      line: r.line_number,
      cwe: r.issue_cwe?.id ? `CWE-${r.issue_cwe.id}` : null,
    });
  });
}

// Metadata for JEDA's own rules (rules/jeda-basic.yaml). Add new rules here.
const JEDA_RULES = {
  "jeda.python.eval-use": {
    sev: "high",
    cwe: "CWE-95",
    title: "Dynamic code execution via eval",
  },
  "jeda.js.eval-use": {
    sev: "high",
    cwe: "CWE-95",
    title: "Dynamic code execution via eval",
  },
    "jeda.c.format-string": {
    sev: "high",
    cwe: "CWE-134",
    title: "Format string from a non-literal argument",
  },
  "jeda.c.system-call": {
    sev: "high",
    cwe: "CWE-78",
    title: "OS command run with a non-literal argument",
  },
  "jeda.c.gets-use": {
    sev: "high",
    cwe: "CWE-242",
    title: "Use of gets() (always unsafe)",
  },
  "jeda.c.unbounded-copy": {
    sev: "low",
    cwe: "CWE-120",
    title: "Copy function with no length limit",
  },
};

// Opengrep prefixes rule IDs with the mounted folder name ("rules.jeda...."), so strip it.
const jedaKey = (id) => {
  const i = id.indexOf("jeda.");
  return i >= 0 ? id.slice(i) : id;
};

function parseSarif(tool) {
  return (raw) => {
    const data = JSON.parse(raw);
    const out = [];
    for (const run of data.runs ?? []) {
      // Some tools put the severity on the rule definition, not on each result.
      const ruleLevels = new Map();
      for (const rule of run.tool?.driver?.rules ?? []) {
        ruleLevels.set(rule.id, rule.defaultConfiguration?.level);
      }
      for (const r of run.results ?? []) {
        const loc = r.locations?.[0]?.physicalLocation;
        const id = r.ruleId ?? "unknown";
        const meta = JEDA_RULES[jedaKey(id)];
        const level = r.level ?? ruleLevels.get(id);
        out.push(
          makeFinding({
            tool,
            ruleId: jedaKey(id),
            severity: meta?.sev ?? SARIF_SEV[level] ?? "medium",
            title: meta?.title ?? id.split(".").pop(),
            message: r.message?.text ?? "",
            file: relPath(loc?.artifactLocation?.uri ?? ""),
            line: loc?.region?.startLine ?? 0,
            cwe: meta?.cwe ?? null,
          }),
        );
      }
    }
    return out;
  };
}

const ESLINT_RULES = {
  "security/detect-eval-with-expression": {
    sev: "high",
    cwe: "CWE-95",
    title: "Dynamic code execution via eval",
  },
  "security/detect-child-process": {
    sev: "medium",
    cwe: "CWE-78",
    title: "Child process execution",
  },
  "security/detect-non-literal-fs-filename": {
    sev: "low",
    conf: "low",
    cwe: "CWE-22",
    title: "File path from variable (path traversal risk)",
  },
  "security/detect-non-literal-require": {
    sev: "medium",
    cwe: "CWE-829",
    title: "Dynamic require()",
  },
  "security/detect-unsafe-regex": {
    sev: "medium",
    cwe: "CWE-1333",
    title: "Regex vulnerable to ReDoS",
  },
  "security/detect-non-literal-regexp": {
    sev: "low",
    cwe: "CWE-1333",
    title: "RegExp built from variable",
  },
  "security/detect-possible-timing-attacks": {
    sev: "low",
    cwe: "CWE-208",
    title: "Possible timing attack",
  },
  "security/detect-pseudoRandomBytes": {
    sev: "medium",
    cwe: "CWE-338",
    title: "Weak random bytes",
  },
  "security/detect-new-buffer": {
    sev: "low",
    cwe: null,
    title: "Deprecated new Buffer()",
  },
  "security/detect-buffer-noassert": {
    sev: "low",
    cwe: null,
    title: "Buffer noAssert usage",
  },
  "security/detect-bidi-characters": {
    sev: "high",
    cwe: "CWE-94",
    title: "Hidden bidirectional characters",
  },
  "security/detect-disable-mustache-escape": {
    sev: "medium",
    cwe: "CWE-79",
    title: "Template escaping disabled",
  },
  "security/detect-no-csrf-before-method-override": {
    sev: "medium",
    cwe: "CWE-352",
    title: "CSRF middleware order issue",
  },
};

function parseEslint(raw) {
  const files = JSON.parse(raw);
  const findings = [];
  const unparsed = [];
  for (const file of files) {
    for (const m of file.messages ?? []) {
      if (!m.ruleId) {
        if (m.fatal) unparsed.push(relPath(file.filePath)); // parse error: report it, don't hide it
        continue;
      }
      const meta = ESLINT_RULES[m.ruleId] ?? {};
      findings.push(
        makeFinding({
          tool: "eslint",
          ruleId: m.ruleId,
          severity: meta.sev ?? "low",
          title: meta.title ?? m.ruleId,
          message: m.message,
          file: relPath(file.filePath),
          line: m.line ?? 0,
          cwe: meta.cwe ?? null,
          confidence: meta.conf ?? "medium",
        }),
      );
    }
  }
  const notes = unparsed.length
    ? `${unparsed.length} file(s) could not be parsed, e.g. ${unparsed.slice(0, 3).join(", ")}`
    : undefined;
  return { findings, notes };
}

// Secrets: the report is already redacted by --redact, and we never read Secret/Match anyway.
function parseGitleaks(raw) {
  const items = JSON.parse(raw || "[]") ?? [];
  return items.map((f) =>
    makeFinding({
      tool: "gitleaks",
      category: "secret",
      ruleId: f.RuleID,
      severity: "high",
      confidence: "medium",
      title: `Possible secret: ${f.Description ?? f.RuleID}`,
      message: `A value matching the "${f.RuleID}" pattern was found. The value is not stored.`,
      file: relPath(f.File ?? ""),
      line: f.StartLine ?? 0,
      cwe: "CWE-798",
    }),
  );
}

// ---------- C/C++: cppcheck ----------
// Severity mapping is JEDA's judgement: cppcheck "error" covers memory-safety bugs
// (overflow, null deref, leak, uninitialized use), "warning" is less certain.
const CPPCHECK_SEV = {
  error: "high",
  warning: "medium",
  portability: "low",
  performance: "info",
  style: "info",
  information: "info",
};
const CPPCHECK_TITLES = {
  bufferAccessOutOfBounds: "Buffer access out of bounds",
  arrayIndexOutOfBounds: "Array index out of bounds",
  arrayIndexOutOfBoundsCond: "Array index out of bounds (conditional)",
  nullPointer: "Null pointer dereference",
  nullPointerRedundantCheck: "Possible null pointer dereference",
  memleak: "Memory leak",
  resourceLeak: "Resource leak",
  uninitvar: "Use of uninitialized variable",
  doubleFree: "Double free",
  deallocuse: "Use after free",
  invalidPrintfArgType_s: "printf argument type mismatch",
  wrongPrintfScanfArgNum: "printf/scanf argument count mismatch",
};

// cppcheck calls these "error", but they are not memory-safety bugs
const CPPCHECK_SEV_OVERRIDE = { virtualDestructor: "low", uninitvar: "medium" };
function parseCppcheck(raw) {
  const findings = [];
  for (const line of raw.split(/\r?\n/)) {
    const p = line.split("\t");
    if (p.length < 6) continue; // not a finding line
    const [file, ln, sev, id, cwe, ...rest] = p;
    if (!file || !Number(ln)) continue;
    const message = rest.join("\t");
    findings.push(
      makeFinding({
        tool: "cppcheck",
        ruleId: id,
        severity: CPPCHECK_SEV[sev] ?? "info",
        confidence: sev === "error" ? "medium" : "low",
        title:
          CPPCHECK_TITLES[id] ??
          (message.length > 110 ? message.slice(0, 107) + "..." : message),
        message,
        file: relPath(file),
        line: Number(ln),
        cwe: Number(cwe) > 0 ? `CWE-${cwe}` : null,
      }),
    );
  }
  return findings;
}

export const TOOLS = [
  {
    name: "bandit",
    needs: ["python"],
    command: [
      "bandit",
      "-r",
      "/src",
      "-f",
      "json",
      "-o",
      "/out/bandit.json",
      "-q",
      "-x",
      "/src/node_modules,/src/.git",
    ],
    outFile: "bandit.json",
    parse: parseBandit,
  },
  {
    name: "opengrep",
    needs: ["python", "javascript", "typescript", "c", "cpp"],
    command: [
      "opengrep",
      "scan",
      "-f",
      "/rules",
      "--sarif-output=/out/opengrep.sarif",
      "/src",
    ],
    outFile: "opengrep.sarif",
    parse: parseSarif("opengrep"),
  },
  {
    name: "eslint",
    needs: ["javascript", "typescript"],
    command: [
      "env",
      "ESLINT_USE_FLAT_CONFIG=false",
      "/opt/eslint/node_modules/.bin/eslint",
      "--no-eslintrc",
      "-c",
      "/opt/eslint/eslintrc.json",
      "--resolve-plugins-relative-to",
      "/opt/eslint",
      "--no-inline-config",
      "--ext",
      ".js,.jsx,.mjs,.cjs,.ts,.tsx",
      "--ignore-pattern",
      "**/node_modules/**",
      "--ignore-pattern",
      "**/dist/**",
      "--ignore-pattern",
      "**/build/**",
      "--ignore-pattern",
      "**/*.min.js",
      "--ignore-pattern",
      "**/*.d.ts",
      "-f",
      "json",
      "-o",
      "/out/eslint.json",
      ".",
    ],
    outFile: "eslint.json",
    parse: parseEslint,
  },
  {
    name: "gitleaks",
    needs: [],
    command: [
      "gitleaks",
      "dir",
      "/src",
      "-c",
      "/rules/gitleaks.toml",
      "-i",
      "/rules",
      "--ignore-gitleaks-allow",
      "--max-target-megabytes",
      "5",
      "--report-format",
      "json",
      "--report-path",
      "/out/gitleaks.json",
      "--redact=100",
      "--no-banner",
      "--exit-code",
      "0",
    ],
    outFile: "gitleaks.json",
    parse: parseGitleaks,
  },
    {
    name: "cppcheck",
    needs: ["c", "cpp"],
    command: [
      "cppcheck",
      "/src",
      "--enable=warning,portability",
      "--suppress=missingInclude",
      "--suppress=missingIncludeSystem",
      "-i", "/src/node_modules",
      "-i", "/src/.git",
      "-i", "/src/vendor",
      "-i", "/src/build",
      "-i", "/src/dist",
      "-q",
      "--template={file}\\t{line}\\t{severity}\\t{id}\\t{cwe}\\t{message}",
      "--output-file=/out/cppcheck.txt",
    ],
    outFile: "cppcheck.txt",
    parse: parseCppcheck,
  },
];

// ---------- SCA: OSV-Scanner ----------
// Network is ON here on purpose (osv-scanner queries api.osv.dev).
// The repo is mounted read-only and no repo code is executed.
export async function runOsv({ repoDir, outDir, timeoutMs = 180_000 }) {
  const name = `jeda-osv-${crypto.randomBytes(4).toString("hex")}`;
  const args = [
    "run",
    "--rm",
    "--name",
    name,
    "--memory",
    "1g",
    "--cpus",
    "1",
    "--pids-limit",
    "256",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--mount",
    `type=bind,source=${repoDir},target=/src,readonly`,
    "--mount",
    `type=bind,source=${outDir},target=/out`,
    IMAGE,
    "sh",
    "-c",
    "osv-scanner scan source -r --format json /src > /out/osv.json 2> /out/osv.err",
  ];
  const res = await run("docker", args, timeoutMs);
  if (res.killed) await run("docker", ["rm", "-f", name], 30_000);
  return res; // a non-zero exit code is normal when vulnerabilities are found
}

const scoreToSev = (n) =>
  n >= 9
    ? "critical"
    : n >= 7
      ? "high"
      : n >= 4
        ? "medium"
        : n > 0
          ? "low"
          : null;

export function parseOsv(raw) {
  const data = JSON.parse(raw);
  const sevMap = {
    CRITICAL: "critical",
    HIGH: "high",
    MODERATE: "medium",
    MEDIUM: "medium",
    LOW: "low",
  };
  const out = [];
  for (const res of data.results ?? []) {
    const manifest = (res.source?.path ?? "").replace(/^\/src\//, "");
    for (const p of res.packages ?? []) {
      // osv-scanner groups IDs that describe the same vulnerability (e.g. GHSA + CVE)
      const groupOf = new Map();
      for (const g of p.groups ?? [])
        for (const id of g.ids ?? []) groupOf.set(id, g);
      const emitted = new Set();
      for (const v of p.vulnerabilities ?? []) {
        const g = groupOf.get(v.id);
        if (g) {
          if (emitted.has(g)) continue; // same vulnerability under another ID
          emitted.add(g);
        }
        const sev =
          scoreToSev(parseFloat(g?.max_severity)) ??
          sevMap[String(v.database_specific?.severity ?? "").toUpperCase()] ??
          "medium";
        out.push(
          makeFinding({
            tool: "osv-scanner",
            category: "dependency",
            ruleId: v.id,
            severity: sev,
            confidence: "high", // exact version match against a known advisory
            title: `${p.package.name}@${p.package.version}: ${v.summary ?? v.id}`,
            message: v.summary ?? v.id,
            file: manifest,
            line: 1,
            pkg: p.package.name,
            version: p.package.version,
            aliases: g?.aliases ?? v.aliases ?? [],
          }),
        );
      }
    }
  }
  return out;
}
