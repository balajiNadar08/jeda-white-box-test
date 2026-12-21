import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

SRC = "/src"
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__",
             "site-packages", ".tox", "build", "dist"}


def copy_python(src, dst):
    # Only .py files are copied, and never conftest.py, so a repo cannot change how pytest behaves.
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel = os.path.relpath(root, src)
        for f in files:
            if not f.endswith(".py") or f == "conftest.py":
                continue
            target_dir = os.path.normpath(os.path.join(dst, rel))
            os.makedirs(target_dir, exist_ok=True)
            shutil.copyfile(os.path.join(root, f), os.path.join(target_dir, f))


def read_xml(path):
    tests = []
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return tests
    for tc in root.iter("testcase"):
        status, msg = "passed", ""
        for child in tc:
            if child.tag == "failure":
                status, msg = "failed", (child.get("message") or child.text or "")
            elif child.tag == "error":
                status, msg = "error", (child.get("message") or child.text or "")
            elif child.tag == "skipped":
                status = "skipped"
        name = tc.get("name") or "?"
        parts = (tc.get("classname") or "").split(".")[1:]  # drop the module name
        tests.append({
            "id": "::".join(["test_generated.py", *parts, name]),
            "name": name,
            "status": status,
            "message": msg.strip()[:300],
        })
    return tests


def main():
    test_file, rel_file, result_path = sys.argv[1], sys.argv[2], sys.argv[3]

    # Optional 4th argument: a JSON file listing the test ids to run (used to re-run passing tests only).
    select = []
    if len(sys.argv) > 4:
        try:
            with open(sys.argv[4], encoding="utf-8") as fh:
                select = [s for s in json.load(fh)
                          if isinstance(s, str) and s.startswith("test_generated.py")]
        except Exception:
            select = []
    targets = select or ["test_generated.py"]

    work = tempfile.mkdtemp(prefix="jeda-")
    repo = os.path.join(work, "repo")
    os.makedirs(repo)
    copy_python(SRC, repo)
    shutil.copyfile(test_file, os.path.join(repo, "test_generated.py"))

    xml_path = os.path.join(work, "report.xml")
    cov_json = os.path.join(work, "cov.json")
    env = dict(os.environ)
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        COVERAGE_FILE=os.path.join(work, "cov.data"),
        PYTHONPATH=os.pathsep.join([repo, os.path.join(repo, "src")]),
    )

    out = {"exit_code": None, "timed_out": False, "tests": [],
           "coverage": None, "output_tail": ""}
    try:
        p = subprocess.run(
            [sys.executable, "-m", "coverage", "run", "-m", "pytest", "-q",
             "-p", "no:cacheprovider", "--junitxml", xml_path, *targets],
            cwd=repo, env=env, capture_output=True, text=True, timeout=60)
        out["exit_code"] = p.returncode
        out["output_tail"] = (p.stdout + p.stderr)[-1500:]
    except subprocess.TimeoutExpired:
        out["timed_out"] = True
        out["output_tail"] = "tests timed out after 60 seconds"

    out["tests"] = read_xml(xml_path)

    try:
        subprocess.run([sys.executable, "-m", "coverage", "json", "-o", cov_json],
                       cwd=repo, env=env, capture_output=True, text=True, timeout=30)
        with open(cov_json, encoding="utf-8") as fh:
            data = json.load(fh)
        for key, val in data.get("files", {}).items():
            k = key.replace("\\", "/")
            if k == rel_file or k.endswith("/" + rel_file):
                out["coverage"] = {"executed": val["executed_lines"],
                                   "missing": val["missing_lines"]}
                break
    except Exception:
        pass

    os.makedirs(os.path.dirname(result_path), exist_ok=True)
    with open(result_path, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    shutil.rmtree(work, ignore_errors=True)


main()