#!/usr/bin/env python3
"""Check a finished run WITHOUT the AI: python3 verify.py runs/XXXX [--full-ram]

1. the log of tool calls was not changed (hash chain)
2. saved outputs are the ones the agent saw (SHA-256)
3. every cited tool call is run again on the evidence and the quote must be there again
"""
import argparse, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hashlib
from dfir.casefile import chain_hash, norm
from dfir.evidence import LABEL, Evidence, ToolError, blind
from run import load_cfg


def verify(cfg, run_dir, full_ram=False):
    calls, prev, chain = {}, "0" * 64, True
    for line in open(os.path.join(run_dir, "tool_calls.jsonl")):
        e = json.loads(line)
        chain &= e["prev"] == prev and chain_hash(e) == e["hash"]
        prev, calls[e["id"]] = e["hash"], e
    saved = True
    for c, e in calls.items():
        if e["ok"]:
            data = open(os.path.join(run_dir, "outputs", c + ".txt"), "rb").read()
            saved &= hashlib.sha256(data).hexdigest() == e["output_sha256"]
    fresh = Evidence(cfg, tempfile.mkdtemp(prefix="dfir_verify_"))   # empty cache: disk is read again
    ram = fresh if full_ram else Evidence(cfg, cfg["cache_dir"])
    again, res = {}, []
    for f in json.load(open(os.path.join(run_dir, "case.json")))["findings"]:
        if f["status"] == "rejected":
            continue
        items = []
        for ev in f["evidence"]:
            e = calls[ev["call_id"]]
            if e["id"] not in again:
                try:
                    again[e["id"]] = blind(getattr(ram if e["tool"] == "memory" else fresh, e["tool"])(**e["args"]))
                except (ToolError, OSError) as x:
                    again[e["id"]] = "ERROR " + str(x)
            q = norm(ev["quote"])
            items.append({**ev, "found_again": LABEL not in q and any(q in norm(l) for l in again[e["id"]].split("\n"))})
        res.append({"id": f["id"], "technique_id": f["technique_id"], "verified": all(i["found_again"] for i in items), "evidence": items})
    out = {"log_not_changed": chain, "outputs_not_changed": saved, "ram_read_again": full_ram, "findings": res}
    json.dump(out, open(os.path.join(run_dir, "verification.json"), "w"), indent=1, ensure_ascii=False)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--full-ram", action="store_true", help="run Volatility again too (slow)")
    a = ap.parse_args()
    r = verify(load_cfg(a.config), a.run_dir, a.full_ram)
    q = [i["found_again"] for f in r["findings"] for i in f["evidence"]]
    print(f"\nlog unchanged: {r['log_not_changed']}   outputs unchanged: {r['outputs_not_changed']}")
    print(f"quotes found again on the evidence: {sum(q)}/{len(q)}")
    print(f"verified findings: {sum(f['verified'] for f in r['findings'])}/{len(r['findings'])}")
    sys.exit(not (r["log_not_changed"] and r["outputs_not_changed"] and all(q)))
