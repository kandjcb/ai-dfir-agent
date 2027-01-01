#!/usr/bin/env python3
"""Score finished runs: python3 evaluate.py runs/A runs/B ...   (no AI here)

Only findings that passed verify.py and were not rejected by the reviewer are counted.
"""
import argparse, json, os, statistics as stat

HERE = os.path.dirname(os.path.abspath(__file__))


def prf(found, truth):
    tp = len(found & truth)
    p, r = tp / len(found) if found else 0, tp / len(truth)
    return p, r, 2 * p * r / (p + r) if p + r else 0


def score(run_dir, gt):
    case = json.load(open(os.path.join(run_dir, "case.json")))
    ver = {f["id"]: f["verified"] for f in json.load(open(os.path.join(run_dir, "verification.json")))["findings"]}
    kept = [f for f in case["findings"] if f["status"] != "rejected"]
    good = {f["technique_id"] for f in kept if ver.get(f["id"])}
    strict, ext = set(gt["strict"]), set(gt["strict"]) | set(gt["extra"])
    ps, rs, fs = prf(good, strict)
    pe, re_, fe = prf(good, ext)
    meta = json.load(open(os.path.join(run_dir, "meta.json"))) if os.path.exists(os.path.join(run_dir, "meta.json")) else {"phases": []}
    n = lambda k: sum(p.get(k) or 0 for p in meta["phases"])
    cost = {}   # a continued session reports its running total, so keep the highest value per session
    for p in meta["phases"]:
        cost[p["session"]] = max(cost.get(p["session"], 0), p.get("cost_usd") or 0)
    return {"findings": len(good), "recall strict": rs, "precision strict": ps, "F1 strict": fs,
            "recall extended": re_, "precision extended": pe, "F1 extended": fe,
            "final findings with a quote not on the evidence": sum(not ver.get(f["id"]) for f in kept),
            "invented quotes stopped by the tool": sum(r["bad_quote"] for r in case["refused"]),
            "findings rejected by the reviewer": len(case["findings"]) - len(kept),
            "turns": n("turns"), "cost USD (API price)": sum(cost.values()), "minutes": n("seconds") / 60,
            }, sorted(ext - good), sorted(good - ext)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--truth", default=os.path.join(HERE, "grading", "ground_truth.json"))
    a = ap.parse_args()
    gt = json.load(open(a.truth))
    all_ = [(os.path.basename(r.rstrip("/")), *score(r, gt)) for r in a.runs]
    fmt = lambda k, v: f"{v:.0%}" if any(x in k for x in ("recall", "precision", "F1")) else f"{v:.2f}" if isinstance(v, float) else str(v)
    head = ["metric"] + [x[0] for x in all_] + (["mean", "min - max"] if len(all_) > 1 else [])
    rows = []
    for k in all_[0][1]:
        v = [x[1][k] for x in all_]
        rows.append([k] + [fmt(k, x) for x in v] + ([fmt(k, float(stat.mean(v))), f"{fmt(k, min(v))} - {fmt(k, max(v))}"] if len(v) > 1 else []))
    md = "| " + " | ".join(head) + " |\n|" + "---|" * len(head) + "\n" + "\n".join("| " + " | ".join(r) + " |" for r in rows)
    md += f"\n\n{gt.get('note', '')}\n"
    for name, _, missed, extra in all_:
        md += f"\n- {name}: missed {', '.join(missed) or 'nothing'}; not in the ground truth: {', '.join(extra) or 'nothing'}"
    print(md)
    open(os.path.join(HERE, "evaluation.md"), "w").write(md + "\n")
