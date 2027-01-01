#!/usr/bin/env python3
"""Make the zip to hand in: python3 package.py [runs/BEST_RUN ...]   ->  agent-dfir-submission.zip

Without a run name, the newest finished run is used. Raw evidence, tool outputs, the cache and AI session files stay out.
"""
import json, os, re, sys, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from dfir.evidence import _HASH
from dfir.snapshot import status
from report import build
from run import load_cfg

CODE = ["README.md", "config.json", ".gitignore", "app.py", "run.py", "verify.py", "evaluate.py", "report.py", "package.py"]
DIRS = ["dfir", "prompts", "web", "case", "grading", "tests", "docs"]
RUN = ["report.html", "case.json", "tool_calls.jsonl", "events.jsonl", "verification.json", "meta.json", "status.json", "navigator_layer.json", "integrity.json", "chat/chat.json"]
SECRET = re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")


def pick(args):
    if args:
        return [os.path.abspath(a) for a in args]
    base = os.path.join(HERE, "runs")
    done = sorted(d for d in os.listdir(base) if status(os.path.join(base, d))["state"] == "done") if os.path.isdir(base) else []
    return [os.path.join(base, done[-1])] if done else []


def main(args, out=os.path.join(HERE, "agent-dfir-submission.zip"), config=os.path.join(HERE, "config.json")):
    files = [f for f in CODE if os.path.isfile(os.path.join(HERE, f))]
    for d in DIRS:
        for root, sub, names in os.walk(os.path.join(HERE, d)):
            sub[:] = [s for s in sub if s != "__pycache__"]
            files += [os.path.relpath(os.path.join(root, n), HERE) for n in names if not n.endswith((".pyc", ".tmp"))]
    items = [(os.path.join(HERE, f), "agent-dfir/" + f) for f in sorted(files)]
    runs = pick(args)
    for r in runs:
        if status(r)["state"] != "done":
            sys.exit(f"{r} is not a finished run")
        build(load_cfg(config), r)                      # the saved page always has the newest look and answers
        items += [(os.path.join(r, n), f"agent-dfir/runs/{os.path.basename(r)}/{n}") for n in RUN if os.path.isfile(os.path.join(r, n))]
    for src, name in items:
        if "/tests/" in name or name.endswith("dfir/evidence.py") or name.endswith("package.py") or name.endswith(".png"):
            continue
        t = open(src, encoding="utf-8", errors="replace").read()
        if _HASH.search(t) or SECRET.search(t):
            sys.exit(f"STOPPED: {name} contains a password hash or a key. Nothing was written.")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for src, name in items:
            z.write(src, name)
    print(f"{out}\n{len(items)} files, runs included: {', '.join(os.path.basename(r) for r in runs) or 'NONE (finish an investigation first)'}")
    return out


if __name__ == "__main__":
    main(sys.argv[1:])
