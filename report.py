#!/usr/bin/env python3
"""Save a finished run as ONE web page that opens with a double click: python3 report.py runs/XXXX"""
import argparse, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
import sys
sys.path.insert(0, HERE)
from dfir.attack import layer
from dfir.snapshot import snapshot
from run import load_cfg


def build(cfg, run_dir, final=False):
    run_dir = os.path.abspath(run_dir)
    d = snapshot(cfg, run_dir, final=final)
    data = json.dumps(d, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", " ").replace("\u2029", " ")
    page = open(os.path.join(HERE, "web", "index.html"), encoding="utf-8").read().replace("/*SAVED_RUN*/null", data, 1)
    out = os.path.join(run_dir, "report.html")
    open(out, "w", encoding="utf-8").write(page)
    kept = [f for f in d["case"]["findings"] if f["status"] != "rejected"]
    json.dump(layer(cfg, kept, "agent-dfir " + d["id"]), open(os.path.join(run_dir, "navigator_layer.json"), "w"), indent=1)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--final", action="store_true", help="used by run.py at the end of a run")
    a = ap.parse_args()
    print("report:", build(load_cfg(a.config), a.run_dir, a.final))
