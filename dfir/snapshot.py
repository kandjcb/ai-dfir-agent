"""Collect everything about one run, for the live page and for the saved report. No AI here."""
import json, os

from .attack import summary
from .casefile import AREAS


def _json(run_dir, name, default):
    try:
        return json.load(open(os.path.join(run_dir, name), encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _lines(run_dir, name):
    out = []
    try:
        for x in open(os.path.join(run_dir, name), encoding="utf-8"):
            try:
                out.append(json.loads(x))
            except ValueError:
                pass            # last line still being written
    except OSError:
        pass
    return out


def alive(pid):
    try:
        os.kill(int(pid), 0)
        with open(f"/proc/{int(pid)}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, ValueError, TypeError, IndexError):
        return False


def status(run_dir):
    s = _json(run_dir, "status.json", {"state": "stopped", "phase": "", "note": ""})
    if s["state"] == "running" and not alive(s.get("pid")):
        s.update(state="stopped", note="the program was closed before the end")
    return s


def snapshot(cfg, run_dir, after=0, final=False):
    from evaluate import score
    case = _json(run_dir, "case.json", {"leads": [], "findings": [], "covered": {}, "histories": {}, "refused": [], "closed": {}, "summary": ""})
    case["findings"] = [{k: v for k, v in f.items() if k != "versions"} for f in case["findings"]]
    calls = {e["id"]: {"tool": e["tool"], "args": e["args"], "ok": e["ok"], "seconds": e["seconds"], "role": e["role"]}
             for e in _lines(run_dir, "tool_calls.jsonl")}
    ver, st = _json(run_dir, "verification.json", None), status(run_dir)
    if final:
        st = {**st, "state": "done", "note": ""}
    events = _lines(run_dir, "events.jsonl")
    d = {"id": os.path.basename(run_dir), "status": st, "meta": _json(run_dir, "meta.json", {}), "case": case, "calls": calls,
         "verification": ver, "areas": {k: v[0] for k, v in AREAS.items() if cfg.get("memory_image") or not k.startswith("ram_")},
         "events": events[after:], "events_total": len(events),
         "attack": summary(cfg, [f["technique_id"] for f in case["findings"] if f["status"] != "rejected"])}
    gt = cfg.get("ground_truth")
    if ver and st["state"] == "done" and gt and os.path.isfile(gt):
        g = json.load(open(gt))
        s, missed, extra = score(run_dir, g)
        d["score"] = {"numbers": s, "missed": missed, "extra": extra, "truth": g["strict"] + g["extra"], "names": g.get("names", {}), "note": g.get("note", "")}
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    d["chat"] = _json(run_dir, "chat/chat.json", {"items": [], "state": "none"})
    if d["chat"]["state"] == "running":
        if not alive(d["chat"].get("pid")):
            d["chat"].update(state="stopped", note="the question was interrupted, ask again")
            d["chat"]["items"].pop()
        else:
            new = _lines(run_dir, "chat/events.jsonl")[d["chat"]["items"][-1]["first_event"]:]
            d["chat"]["steps"] = [{"tool": e["tool"], "args": e["args"]} for e in new if e["kind"] == "tool"]
    d["chat"].pop("session", None)
    d["integrity"] = _json(run_dir, "integrity.json", None)
    if d["integrity"] and d["integrity"]["state"] == "running" and not alive(d["integrity"].get("pid")):
        d["integrity"] = None
    d["evidence"] = {"disk": cfg.get("disk_image") or cfg["evidence_root"], "ram": cfg.get("memory_image", ""),
                     "ticket": open(cfg["ticket"], encoding="utf-8").read()}
    d["earlier"] = _json(os.path.join(here, "grading"), "earlier_runs.json", None)
    return d
