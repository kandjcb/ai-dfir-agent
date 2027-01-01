#!/usr/bin/env python3
"""Start the agent.

  python3 run.py check             test the setup (do this first)
  python3 run.py warm              run the slow RAM plugins once and keep the result (optional)
  python3 run.py investigate       one full investigation
  python3 run.py investigate -n 3  three independent runs, to measure stability
  python3 run.py resume runs/XXXX  continue a run that was stopped (for example by a usage limit)
"""
import argparse, datetime as dt, hashlib, json, os, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from dfir.casefile import CaseFile, load_attack
from dfir.evidence import Evidence, ToolError

PHASES = [("1_investigate", "investigator"), ("2_review", "reviewer"),
          ("3_answer_review", "investigator"), ("4_final_review", "reviewer")]
TASK = {
    "1_investigate": "Investigate this case from zero.\n\n{ticket}",
    "2_review": "Review the findings of this case.\n\n{ticket}",
    "3_answer_review": "You are the investigator again. A second analyst reviewed the case. Call case_status. "
                       "For each open lead: check it, submit a finding if it is true, then close the lead. "
                       "For each rejected or downgraded finding: check the reason. If the reviewer is right, leave it. "
                       "If you have better proof, use update_finding. Then finish with the full summary of the case.\n\n{ticket}",
    "4_final_review": "Some findings are new or were changed after the first review. Call case_status and review only "
                      "the findings that have no review. Do not open new leads. Then finish.\n\n{ticket}",
}


def load_cfg(path):
    cfg = json.load(open(path))
    t = cfg["ticket"]
    here = os.path.dirname(os.path.abspath(path))
    cfg["ticket"] = t if os.path.isabs(t) else os.path.join(here, t)
    c = os.path.expanduser(cfg["cache_dir"])
    cfg["cache_dir"] = c if os.path.isabs(c) else os.path.join(here, c)
    g = cfg.get("ground_truth")
    if g and not os.path.isabs(g):
        cfg["ground_truth"] = os.path.join(here, g)
    return cfg


def check(cfg):
    good = True

    def show(ok, name, detail="", needed=True):
        nonlocal good
        good &= ok or not needed
        print(f"[{'OK' if ok else 'FAIL' if needed else 'WARN'}] {name}{': ' + detail if detail else ''}")

    ev = Evidence(cfg, cfg["cache_dir"])
    there = os.path.isdir(os.path.join(ev.root, "etc"))
    show(there, "evidence disk", ev.root if there else ev.root + " is not mounted")
    if there:
        ro = ev.is_read_only()
        show(ro or cfg.get("allow_writable_test_evidence", False), "evidence is read-only", "yes" if ro else "NO, writable")
        for p in ("/var/log/audit", "/var/log/journal"):
            try:
                n = len(os.listdir(ev._need(p)))
                show(n > 0, "readable " + p, f"{n} entries", False)
            except (OSError, ToolError) as e:
                show(False, "readable " + p, str(e), False)
    if cfg.get("memory_image"):
        show(os.path.isfile(ev.mem), "RAM image", ev.mem)
        show(bool(ev.vol), "Volatility", " ".join(ev.vol) or "not found: set vol_command in config.json")
        if ev.vol and os.path.isfile(ev.mem):
            try:
                n = ev._vol_run("linux.pslist").count("\n")
                show(n > 5, "Volatility + kernel symbols (linux.pslist)", f"{n} lines")
            except (ToolError, OSError, subprocess.TimeoutExpired) as e:
                show(False, "Volatility + kernel symbols", str(e)[-300:])
    show(bool(shutil.which("journalctl")), "journalctl", needed=False)
    t = load_attack(cfg.get("attack_json"))
    show(bool(t), "ATT&CK data", f"{len(t)} techniques" if t else "not found, technique names will not be checked", False)
    show(bool(shutil.which("claude")), "Claude Code", shutil.which("claude") or "not in PATH")
    if shutil.which("claude"):
        v = subprocess.run(["claude", "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
        try:
            p = subprocess.run(["claude", "-p", "Reply with the word OK", "--tools", "", "--strict-mcp-config",
                                "--output-format", "json", *model_args(cfg)], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=240, cwd=cfg["cache_dir"], env=plan_env())
            try:
                j = json.loads(p.stdout)
            except ValueError:
                j = {"is_error": True, "result": p.stderr or p.stdout}
            used = [m for m in (j.get("modelUsage") or {}) if "haiku" not in m]
            fine = p.returncode == 0 and not j.get("is_error")
            show(fine, "Claude answers", f"{v}, model {', '.join(used) or cfg['model']}" if fine
                 else short(j.get("result"), 200) + " -> try: claude update")
            if fine and used:
                show(any(m.startswith(cfg["model"]) for m in used), "right model", f"asked {cfg['model']}, got {', '.join(used)}", False)
        except subprocess.TimeoutExpired:
            show(False, "Claude answers", "no answer after 4 minutes")
    print("\nReady." if good else "\nFix the FAIL lines first.")
    return good


def short(v, n=110):
    s = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "..."


def plan_env():
    """Use the Claude subscription: an API key in the environment would be billed instead."""
    return {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}


def model_args(cfg):
    return ["--model", cfg["model"]] + (["--effort", cfg["effort"]] if cfg.get("effort") else [])


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(run_dir, phase, role, kind, **k):
    """One line per thing that happens. The web page reads this file live."""
    with open(os.path.join(run_dir, "events.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"time": now(), "phase": phase, "role": role, "kind": kind, **k}, ensure_ascii=False) + "\n")


def set_status(run_dir, state, phase="", note=""):
    p = os.path.join(run_dir, "status.json")
    with open(p + ".tmp", "w") as f:
        json.dump({"state": state, "phase": phase, "note": note, "pid": os.getpid(), "time": now()}, f)
    os.replace(p + ".tmp", p)


def run_claude(cfg, cfg_path, run_dir, phase, role, prompt, session=None):
    empty = os.path.join(run_dir, "empty")            # no CLAUDE.md, no project files around the agent
    os.makedirs(empty, exist_ok=True)
    mcp = {"mcpServers": {"dfir": {"command": sys.executable, "args": [os.path.join(HERE, "dfir", "server.py")],
           "env": {"DFIR_CONFIG": cfg_path, "DFIR_RUN": run_dir, "DFIR_ROLE": role, "DFIR_PHASE": phase}}}}
    mcp_file = os.path.join(run_dir, f"mcp_{phase}.json")
    json.dump(mcp, open(mcp_file, "w"))
    cmd = ["claude", "-p", *model_args(cfg), "--tools", "", "--allowedTools", "mcp__dfir__*",
           "--permission-mode", "dontAsk", "--strict-mcp-config", "--mcp-config", mcp_file,
           "--system-prompt-file", os.path.join(HERE, "prompts", role + ".md"),
           "--max-turns", str(cfg["max_turns_per_phase"]), "--output-format", "stream-json", "--verbose"]
    if session:
        cmd += ["--resume", session]
    env = {**plan_env(), "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1", "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
           "ENABLE_TOOL_SEARCH": "false", "MCP_TOOL_TIMEOUT": "3600000", "MCP_TIMEOUT": "60000"}
    res = {}
    with open(os.path.join(run_dir, f"stream_{phase}.jsonl"), "a") as log, \
            open(os.path.join(run_dir, f"stderr_{phase}.txt"), "a") as errf:
        p = subprocess.Popen(cmd, cwd=empty, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf, text=True)
        p.stdin.write(prompt)
        p.stdin.close()
        for line in p.stdout:
            log.write(line)
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("type") == "system" and m.get("subtype") == "init":
                res["tools"] = m.get("tools", [])
            content = m.get("message", {}).get("content") if m.get("type") in ("assistant", "user") else None
            for b in content if isinstance(content, list) else []:
                if b.get("type") == "text" and m["type"] == "assistant" and b["text"].strip():
                    print("   AI:", short(b["text"], 300))
                    event(run_dir, phase, role, "text", text=b["text"].strip()[:4000])
                elif b.get("type") == "tool_use":
                    name = b["name"].replace("mcp__dfir__", "")
                    print("   ->", name, short(b["input"]))
                    event(run_dir, phase, role, "tool", use=b.get("id"), tool=name, args=b["input"])
                elif b.get("type") == "tool_result":
                    c = b.get("content")
                    t = c if isinstance(c, str) else "".join(x.get("text", "") for x in c or [] if isinstance(x, dict))
                    cid = re.match(r"call_id=(C\d+)", t)
                    bad = bool(b.get("is_error"))
                    if bad:
                        print("      refused/error:", short(t, 220))
                    event(run_dir, phase, role, "result", use=b.get("tool_use_id"), ok=not bad, call=cid[1] if cid else "",
                          text=t[:600] if bad or not cid else "")
            if m.get("type") == "result":
                res.update(m)
        p.wait()
    return res


def investigate(cfg, cfg_path, run_dir):
    os.makedirs(run_dir, exist_ok=True)
    ticket, meta_path = open(cfg["ticket"]).read(), os.path.join(run_dir, "meta.json")
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {
        "model": cfg["model"], "effort": cfg.get("effort", ""), "started": now(), "phases": []}
    json.dump(meta, open(meta_path, "w"), indent=1)
    lang = cfg.get("language")
    if lang:
        ticket += (f"\n\nLanguage: write every title, explanation, question, conclusion and summary in simple {lang}, "
                   "with short sentences. Never translate a quote from the evidence.")
    for phase, role in PHASES:
        s = CaseFile(run_dir, cfg, role).s
        if phase in s["closed"]:
            continue
        if phase == "4_final_review" and all("review" in f for f in s["findings"]):
            continue
        print(f"\n===== {phase} ({role}) =====")
        set_status(run_dir, "running", phase)
        event(run_dir, phase, role, "phase")
        prompt, session = TASK[phase].format(ticket=ticket), None
        if any(e["role"] == role for e in CaseFile(run_dir, cfg, role).tools.values()) and phase[0] in "12":
            prompt = "This phase was interrupted. Call case_status and continue from there.\n\n" + prompt
        for attempt in range(4):
            r = run_claude(cfg, cfg_path, run_dir, phase, role, prompt, session)
            meta["phases"].append({"phase": phase, "turns": r.get("num_turns"), "cost_usd": r.get("total_cost_usd"),
                                   "seconds": round((r.get("duration_ms") or 0) / 1000), "result": r.get("subtype"),
                                   "session": r.get("session_id"), "tools": r.get("tools"),
                                   "models": sorted(m for m in (r.get("modelUsage") or {}) if "haiku" not in m)})
            json.dump(meta, open(meta_path, "w"), indent=1)
            case = CaseFile(run_dir, cfg, role)
            if phase in case.s["closed"]:
                break
            if r.get("is_error") and r.get("subtype") != "error_max_turns" or not r:
                print("\nSTOPPED:", short(r.get("result") or r.get("errors") or "Claude Code did not answer", 400))
                print(f"See {run_dir}/stderr_{phase}.txt\nContinue later with: python3 run.py resume {run_dir}")
                why = short(r.get("result") or r.get("errors") or "Claude Code did not answer", 400)
                event(run_dir, phase, role, "stop", text=why)
                set_status(run_dir, "stopped", phase, why)
                return False
            session = r.get("session_id")
            prompt = "You stopped, but the phase is not closed. Do the missing work, then call finish.\n- " + "\n- ".join(case.missing())
        else:
            print(f"{phase} was not closed after 4 tries. Continue with: python3 run.py resume {run_dir}")
            set_status(run_dir, "stopped", phase, "phase not closed after 4 tries")
            return False
    set_status(run_dir, "running", "5_verify")
    event(run_dir, "5_verify", "script", "phase")
    subprocess.run([sys.executable, os.path.join(HERE, "verify.py"), "--config", cfg_path, run_dir])
    event(run_dir, "5_verify", "script", "done")
    subprocess.run([sys.executable, os.path.join(HERE, "report.py"), "--final", "--config", cfg_path, run_dir])
    set_status(run_dir, "done")          # last: "done" means every file is written
    return True


def ask(cfg, cfg_path, run_dir, question):
    """One question of the analyst about a finished case. Kept apart in chat/, so the investigation log does not change."""
    from report import build
    chat, path = os.path.join(run_dir, "chat"), os.path.join(run_dir, "chat", "chat.json")
    os.makedirs(chat, exist_ok=True)
    s = json.load(open(path)) if os.path.exists(path) else {"items": []}
    if not os.path.exists(os.path.join(chat, "case.json")):
        case = json.load(open(os.path.join(run_dir, "case.json")))
        case["findings"] = [{**{k: v for k, v in f.items() if k not in ("versions", "evidence", "review")},
                             "proof": [e["quote"] for e in f["evidence"]]} for f in case["findings"]]
        json.dump({**case, "answers": []}, open(os.path.join(chat, "case.json"), "w"), ensure_ascii=False)
    ev = os.path.join(chat, "events.jsonl")
    item = {"question": question, "time": now(), "first_event": sum(1 for _ in open(ev)) if os.path.exists(ev) else 0}
    s["items"].append(item)

    def save(state, note=""):
        s.update(state=state, note=note, pid=os.getpid())
        json.dump(s, open(path + ".tmp", "w"), indent=1, ensure_ascii=False)
        os.replace(path + ".tmp", path)

    save("running")
    count = lambda: len(json.load(open(os.path.join(chat, "case.json"))).get("answers", []))
    before, prompt, why = count(), "Question: " + question, ""
    for _ in range(3):
        r = run_claude(cfg, cfg_path, chat, "ask", "assistant", prompt, s.get("session"))
        if count() > before:
            s["session"] = r.get("session_id")
            item.update(json.load(open(os.path.join(chat, "case.json")))["answers"][-1])
            save("done")
            build(cfg, run_dir)
            return True
        if r.get("is_error") or not r:
            why = short(r.get("result") or r.get("errors") or "Claude Code did not answer", 300)
            if not s.pop("session", None):
                break               # a new session failed too: usage limit or login problem
        else:
            s["session"] = r.get("session_id")
            prompt = "Now call give_answer to answer this question: " + question
    s["items"].pop()
    save("stopped", why or "the AI gave no answer with proof, ask again in other words")
    return False


def integrity(cfg, run_dir):
    """Is the evidence still the same as on the day it was copied? No AI. Reads everything, so it is slow."""
    from report import build
    path = os.path.join(run_dir, "integrity.json")
    out = {"state": "running", "pid": os.getpid(), "time": now(), "items": []}

    def save():
        json.dump(out, open(path + ".tmp", "w"), indent=1)
        os.replace(path + ".tmp", path)

    save()
    img, mem = os.path.expanduser(cfg.get("disk_image") or ""), os.path.expanduser(cfg.get("memory_image") or "")
    if img:
        it = {"name": "Disk", "file": os.path.basename(img), "kind": "MD5", "expected": cfg.get("disk_md5", ""), "actual": "", "same": None, "note": ""}
        print("disk ...", flush=True)
        if not os.path.isfile(img):
            it["note"] = "disk image not found: " + img
        elif not shutil.which("ewfverify"):
            it["note"] = "ewfverify is not installed"
        else:
            p = subprocess.run(["ewfverify", img], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
            stored = re.search(r"MD5 hash stored in file:\s*([0-9a-f]{32})", p.stdout)
            real = re.search(r"MD5 hash calculated over data:\s*([0-9a-f]{32})", p.stdout)
            it["expected"] = it["expected"] or (stored[1] if stored else "")
            if real:
                it.update(actual=real[1], same=p.returncode == 0 and real[1] == it["expected"] and (not stored or stored[1] == real[1]) if it["expected"] else None)
            else:
                it["note"] = "ewfverify failed: " + short(p.stderr or p.stdout, 200)
        out["items"].append(it)
        save()
    if mem:
        it = {"name": "RAM", "file": os.path.basename(mem), "kind": "SHA-256", "expected": cfg.get("memory_sha256", ""), "actual": "", "same": None, "note": ""}
        print("RAM ...", flush=True)
        try:
            h = hashlib.sha256()
            with open(mem, "rb") as f:
                for b in iter(lambda: f.read(1 << 22), b""):
                    h.update(b)
            it["actual"] = h.hexdigest()
            it["same"] = it["actual"] == it["expected"] if it["expected"] else None
        except OSError as e:
            it["note"] = str(e)
        out["items"].append(it)
    for it in out["items"]:
        if it["same"] is None and not it["note"]:
            it["note"] = "no hash from the day of the copy to compare with"
        print(it["name"], "SAME" if it["same"] else "DIFFERENT" if it["same"] is False else "not checked: " + it["note"], it["actual"])
    out.update(state="done", time=now())
    save()
    build(cfg, run_dir)
    return all(it["same"] for it in out["items"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["check", "warm", "investigate", "resume", "ask", "integrity"])
    ap.add_argument("run_dir", nargs="?")
    ap.add_argument("-n", type=int, default=1)
    ap.add_argument("--question", default="", help="for ask")
    ap.add_argument("--no-check", action="store_true", help="skip the setup test")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    a = ap.parse_args()
    cfg = load_cfg(a.config)
    os.makedirs(cfg["cache_dir"], exist_ok=True)
    full = os.path.join(cfg["cache_dir"], "config_full.json")   # same settings with absolute paths
    json.dump(cfg, open(full, "w"), indent=1)
    if a.action == "check":
        sys.exit(not check(cfg))
    if a.action == "warm":
        ev = Evidence(cfg, cfg["cache_dir"])
        print("indexing files ...", len(ev.index()), "files")
        for p in ["linux.pstree", "linux.psaux", "linux.bash", "linux.sockstat", "linux.check_modules",
                  "linux.hidden_modules", "linux.check_creds", "linux.malfind", "linux.lsof"]:
            print(p, "...", end=" ", flush=True)
            try:
                print(len(ev._vol_run(p).split("\n")), "lines")
            except (ToolError, OSError, subprocess.TimeoutExpired) as e:
                print("failed:", str(e)[-200:])
        return
    if a.action in ("ask", "integrity"):
        if not a.run_dir or not os.path.isfile(os.path.join(a.run_dir, "verification.json")):
            sys.exit("give the folder of a finished run")
        d = os.path.abspath(a.run_dir)
        sys.exit(not (ask(cfg, full, d, a.question.strip()) if a.action == "ask" and a.question.strip() else
                      integrity(cfg, d) if a.action == "integrity" else sys.exit("give --question")))
    if a.action == "resume":
        if not a.run_dir or not os.path.isfile(os.path.join(a.run_dir, "case.json")):
            sys.exit("give an existing run folder")
        sys.exit(not investigate(cfg, full, os.path.abspath(a.run_dir)))
    if not a.no_check and not check(cfg):
        sys.exit(1)
    for i in range(a.n):
        d = os.path.abspath(a.run_dir) if a.run_dir and a.n == 1 else os.path.join(
            HERE, "runs", dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
        print(f"\n##### run {i + 1} of {a.n}: {d}")
        if not investigate(cfg, full, d):
            sys.exit(1)


if __name__ == "__main__":
    main()
