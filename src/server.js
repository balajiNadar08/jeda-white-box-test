import express from "express";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runScan, makeScanId, GITHUB_RE } from "./scan.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "out");
const PORT = Number(process.env.PORT ?? 3001);
const HOST = process.env.HOST ?? "127.0.0.1"; // local only unless you choose otherwise
const MAX_QUEUE = 3;
const ID_RE = /^[0-9A-Za-z-]+$/;

const scans = new Map(); // id -> scan record
const queue = []; // ids waiting to run
let running = false;

const view = (s) => ({
  id: s.id,
  status: s.status, // queued | running | done | failed
  target: s.target,
  createdAt: s.createdAt,
  startedAt: s.startedAt,
  finishedAt: s.finishedAt,
  durationMs: s.durationMs,
  steps: s.steps,
  summary: s.summary,
  error: s.error,
});

async function pump() {
  if (running) return;
  const id = queue.shift();
  if (!id) return;
  running = true;
  const s = scans.get(id);
  s.status = "running";
  s.startedAt = Date.now();
  try {
    const report = await runScan(s.target, {
      scanId: s.id,
      onProgress: (step) => {
        console.log(`[${s.id}] ${step}`);
        s.steps.push({ step, at: Date.now() });
      },
    });
    s.status = "done";
    s.summary = report.summary;
    s.durationMs = report.durationMs;
  } catch (e) {
    s.status = "failed";
    s.error = e.message;
    console.error(`[${s.id}] failed: ${e.message}`);
  }
  s.finishedAt = Date.now();
  running = false;
  pump();
}

// Load finished scans from disk, so they survive restarts (and double as a cached demo).
async function loadExisting() {
  let entries = [];
  try {
    entries = await fs.readdir(OUT, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (!e.isDirectory() || !/^\d{4}-/.test(e.name)) continue;
    try {
      const r = JSON.parse(
        await fs.readFile(path.join(OUT, e.name, "report.json"), "utf8"),
      );
      const t = Date.parse(
        r.scanId.slice(0, 10) +
          "T" +
          r.scanId.slice(11, 19).replace(/-/g, ":") +
          "Z",
      );
      scans.set(r.scanId, {
        id: r.scanId,
        status: "done",
        target: r.source?.url ?? r.source?.path ?? "",
        createdAt: Number.isNaN(t) ? undefined : t,
        durationMs: r.durationMs,
        steps: [],
        summary: r.summary,
      });
    } catch {
      /* incomplete scan folder, ignore */
    }
  }
}

const app = express();
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(ROOT, "web"))); // the dashboard will live here

app.get("/api/health", (_req, res) =>
  res.json({ ok: true, running, queued: queue.length }),
);

// Start a scan
app.post("/api/scans", (req, res) => {
  const url = String(req.body?.url ?? "").trim();
  if (!GITHUB_RE.test(url))
    return res
      .status(400)
      .json({
        error: "Provide a public GitHub URL like https://github.com/owner/repo",
      });
  if (queue.length >= MAX_QUEUE)
    return res
      .status(429)
      .json({ error: "Scanner is busy, try again shortly" });

  const id = makeScanId();
  scans.set(id, {
    id,
    status: "queued",
    target: url,
    createdAt: Date.now(),
    steps: [],
  });
  queue.push(id);
  pump();
  res.status(202).json({ id, status: "queued", position: queue.length });
});

// List scans, newest first
app.get("/api/scans", (_req, res) => {
  const list = [...scans.values()]
    .sort((a, b) => (b.id > a.id ? 1 : -1))
    .map(view);
  res.json(list);
});

// Status of one scan (poll this while it runs)
app.get("/api/scans/:id", (req, res) => {
  const s = ID_RE.test(req.params.id) && scans.get(req.params.id);
  if (!s) return res.status(404).json({ error: "Scan not found" });
  res.json(view(s));
});

// Full report (findings, tool status, languages)
app.get("/api/scans/:id/report", async (req, res) => {
  const id = req.params.id;
  if (!ID_RE.test(id) || !scans.has(id))
    return res.status(404).json({ error: "Scan not found" });
  if (scans.get(id).status !== "done")
    return res
      .status(409)
      .json({ error: "Scan not finished", status: scans.get(id).status });
  try {
    const raw = await fs.readFile(path.join(OUT, id, "report.json"), "utf8");
    res.type("application/json").send(raw);
  } catch {
    res.status(404).json({ error: "Report file missing" });
  }
});

await loadExisting();
app.listen(PORT, HOST, () =>
  console.log(
    `JEDA API on http://${HOST}:${PORT}  (${scans.size} saved scans loaded)`,
  ),
);
