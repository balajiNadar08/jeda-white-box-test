import ast
import json
import keyword
import os
import re
import sys

ROOT = "/src"
OUT = "/out/gen/functions.json"
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "site-packages",
             ".tox", "build", "dist", "docs", "migrations", "tests", "test", "testing"}
SKIP_FILES = {"setup.py", "conftest.py", "manage.py"}
MAX_FILES = 2000
MAX_BYTES = 200_000
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def local_names():
    names = set()
    for base in (ROOT, os.path.join(ROOT, "src")):
        if not os.path.isdir(base):
            continue
        for e in os.listdir(base):
            p = os.path.join(base, e)
            if os.path.isdir(p):
                names.add(e)
            elif e.endswith(".py"):
                names.add(e[:-3])
    return names


def imported_roots(tree):
    roots = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                roots.add(a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
            roots.add(n.module.split(".")[0])
    return roots


def main():
    local = local_names()
    files = []
    count = 0
    for root, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if not name.endswith(".py") or name in SKIP_FILES:
                continue
            if name.startswith("test_") or name.endswith("_test.py"):
                continue
            count += 1
            if count > MAX_FILES:
                break
            full = os.path.join(root, name)
            rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
            entry = {"file": rel, "module": "", "importable": False,
                     "thirdParty": [], "error": None, "functions": []}
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    raise ValueError("file too large")
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
                tree = ast.parse(text)
            except Exception as e:
                entry["error"] = str(e)[:120]
                files.append(entry)
                continue

            parts = rel[:-3].split("/")
            if parts[0] == "src" and len(parts) > 1:
                parts = parts[1:]
            if parts[-1] == "__init__":
                parts = parts[:-1]
            entry["importable"] = bool(parts) and all(
                IDENT.match(p) and not keyword.iskeyword(p) for p in parts)
            entry["module"] = ".".join(parts)

            entry["thirdParty"] = sorted(
                r for r in imported_roots(tree)
                if r not in sys.stdlib_module_names and r not in local)

            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    seg = ast.get_source_segment(text, node) or ""
                    entry["functions"].append({
                        "name": node.name,
                        "lineno": node.lineno,
                        "end_lineno": node.end_lineno,
                        "source": seg[:4000],
                        "async": isinstance(node, ast.AsyncFunctionDef),
                        "decorated": bool(node.decorator_list),
                        "generator": any(isinstance(n, (ast.Yield, ast.YieldFrom))
                                         for n in ast.walk(node)),
                    })
            files.append(entry)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump({"files": files}, fh)


main()