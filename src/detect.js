import fs from "node:fs/promises";
import path from "node:path";

const EXT = {
  ".py": "python",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".c": "c",
  ".h": "c",
  ".cpp": "cpp",
  ".cc": "cpp",
  ".cxx": "cpp",
  ".hpp": "cpp",
};

// Source languages we recognise but have NO analyzer for. They are counted so the
// report can say plainly that these files were not checked.
const UNSUPPORTED_EXT = {
  ".php": "php",
  ".cs": "csharp",
  ".java": "java",
  ".rb": "ruby",
  ".go": "go",
  ".rs": "rust",
  ".kt": "kotlin",
  ".swift": "swift",
  ".scala": "scala",
  ".tf": "terraform",
};

// Manifests whose dependencies are normally resolved from a lockfile next to them.
// Without one we can't be sure the dependency scan read them, so the report says "may not".
const LOCKFILES = {
  "package.json": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
  Gemfile: ["Gemfile.lock"],
  Pipfile: ["Pipfile.lock"],
  "composer.json": ["composer.lock"],
};

// Folders skipped by every tool, so files inside them are not counted either.
const SKIP = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  ".venv",
  "venv",
  "__pycache__",
]);

export const languageOf = (file) =>
  EXT[path.extname(file).toLowerCase()] ?? null;

export async function surveyRepo(root) {
  const languages = {};
  const unsupported = {};
  const missingLockfiles = [];

  async function walk(dir) {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    const files = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));

    for (const [manifest, locks] of Object.entries(LOCKFILES)) {
      if (files.has(manifest) && !locks.some((l) => files.has(l))) {
        missingLockfiles.push({
          manifest: path
            .relative(root, path.join(dir, manifest))
            .split(path.sep)
            .join("/"),
          needs: locks[0],
        });
      }
    }

    for (const e of entries) {
      if (e.isDirectory()) {
        if (!SKIP.has(e.name)) await walk(path.join(dir, e.name));
      } else if (e.isFile()) {
        const ext = path.extname(e.name).toLowerCase();
        if (EXT[ext]) languages[EXT[ext]] = (languages[EXT[ext]] ?? 0) + 1;
        else if (UNSUPPORTED_EXT[ext])
          unsupported[UNSUPPORTED_EXT[ext]] =
            (unsupported[UNSUPPORTED_EXT[ext]] ?? 0) + 1;
      }
    }
  }
  await walk(root);
  return { languages, unsupported, missingLockfiles };
}

export async function detectLanguages(root) {
  return (await surveyRepo(root)).languages;
}
