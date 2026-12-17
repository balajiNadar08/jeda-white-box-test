import crypto from "node:crypto";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function makeFinding(f) {
  const base = {
    category: "SAST",
    tool: "",
    ruleId: "",
    severity: "info",
    confidence: "medium",
    title: "",
    message: "",
    file: "",
    line: 0,
    snippet: "",
    cwe: null,
    language: null,
    ...f,
  };
  base.id = crypto
    .createHash("sha1")
    .update([base.tool, base.ruleId, base.file, base.line, base.pkg ?? "", base.version ?? ""].join("|"))
    .digest("hex")
    .slice(0, 12);
  return base;
}

export function dedupe(findings) {
  const seen = new Map();
  for (const f of findings) if (!seen.has(f.id)) seen.set(f.id, f);
  return [...seen.values()];
}

export function summarize(findings) {
  const s = Object.fromEntries(SEVERITIES.map((k) => [k, 0]));
  for (const f of findings) s[f.severity] = (s[f.severity] ?? 0) + 1;
  return s;
}

const FAMILIES = [
  { family: "eval", re: /\beval\b|B307/i },
  { family: "command-exec", re: /B60[2-7]|child-process|child_process/i },
];

function familyOf(f) {
  if (f.category === "dependency") return null; // SCA findings are never cross-tool merged
  const text = `${f.ruleId} ${f.title}`;
  return FAMILIES.find((x) => x.re.test(text))?.family ?? null;
}

const TEST_RE =
  /(^|\/)(test|tests|__tests__|spec|cypress|e2e)\/|\.(test|spec)\.[jt]sx?$|_test\.py$|(^|\/)test_[^/]*\.py$/i;

export function markTestFiles(findings) {
  for (const f of findings) {
    if (TEST_RE.test(f.file.replace(/\\/g, "/"))) {
      f.context = "test";
      const i = SEVERITIES.indexOf(f.severity);
      f.severity = SEVERITIES[Math.min(i + 1, SEVERITIES.length - 1)];
    }
  }
}

// Merge the same issue reported by several tools into one finding.
export function groupFindings(findings) {
  const groups = new Map();
  const out = [];
  for (const f of findings) {
    const fam = familyOf(f);
    if (!fam) {
      out.push({ ...f, tools: [f.tool], ruleIds: [f.ruleId] });
      continue;
    }
    const key = `${f.file}:${f.line}:${fam}`;
    const g = groups.get(key);
    if (!g) {
      const n = { ...f, family: fam, tools: [f.tool], ruleIds: [f.ruleId] };
      groups.set(key, n);
      out.push(n);
    } else {
      if (!g.tools.includes(f.tool)) g.tools.push(f.tool);
      if (!g.ruleIds.includes(f.ruleId)) g.ruleIds.push(f.ruleId);
      if (SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(g.severity))
        g.severity = f.severity;
      if (g.tools.length > 1) g.confidence = "high";
    }
  }
  return out;
}
