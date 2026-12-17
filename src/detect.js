import fs from 'node:fs/promises';
import path from 'node:path';

const EXT = {
  '.py': 'python',
  '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
  '.ts': 'typescript', '.tsx': 'typescript',
  '.c': 'c', '.h': 'c',
  '.cpp': 'cpp', '.cc': 'cpp', '.cxx': 'cpp', '.hpp': 'cpp',
};
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__']);

export const languageOf = (file) => EXT[path.extname(file).toLowerCase()] ?? null;

export async function detectLanguages(root) {
  const counts = {};
  async function walk(dir) {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      if (e.isDirectory()) {
        if (!SKIP.has(e.name)) await walk(path.join(dir, e.name));
      } else if (e.isFile()) {
        const lang = languageOf(e.name);
        if (lang) counts[lang] = (counts[lang] ?? 0) + 1;
      }
    }
  }
  await walk(root);
  return counts;
}