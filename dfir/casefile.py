"""The case file: leads, findings, coverage and the log of every tool call.

This is where the rules are enforced by code instead of by a polite prompt:
  * a finding is refused if its quote is not really in the tool output
  * the case cannot be closed while an evidence area was not looked at or a lead is open
"""
import hashlib, json, os, re, time

from .evidence import LABEL, iso

# Standard Linux triage areas (not specific to this case). An area is "covered"
# when the agent really made a matching call, not when it says so.
AREAS = {
    "accounts": ("Accounts and groups: /etc/passwd, /etc/shadow, /etc/group, sudoers",
                 lambda t, a: _p(a, r"/etc/(passwd|shadow|group|sudoers)")),
    "logins": ("Logins and boots: login_history, auth.log",
               lambda t, a: t == "login_history" or _p(a, r"auth\.log")),
    "histories": ("Command history of every user and every interpreter: list_histories, then read them",
                  None),
    "execution": ("Executed commands: audit_search",
                  lambda t, a: t == "audit_search"),
    "journal": ("System journal or syslog around the incident",
                lambda t, a: t == "journal_search" or _p(a, r"/var/log/syslog")),
    "scheduled": ("Scheduled jobs: /etc/cron*, /var/spool/cron, timers",
                  lambda t, a: _p(a, r"cron|\.timer")),
    "services": ("Boot and service persistence: /etc/systemd, rc.local, ld.so.preload, profile scripts",
                 lambda t, a: _p(a, r"systemd|rc\.local|ld\.so\.preload|profile|bashrc")),
    "ssh": ("SSH: authorized_keys, sshd_config",
            lambda t, a: _p(a, r"\.ssh|/etc/ssh|authorized_keys")),
    "privileged_files": ("setuid / setgid files",
                         lambda t, a: t == "find_files" and a.get("setuid_only")),
    "temp_files": ("Temporary and staging folders: /tmp, /var/tmp, /dev/shm",
                   lambda t, a: _p(a, r"/tmp|/shm")),
    "timeline": ("File timeline of the incident window",
                 lambda t, a: t == "file_timeline"),
    "ram_processes": ("RAM: processes", lambda t, a: _v(t, a, r"ps|envars|elfs|lsof")),
    "ram_shell": ("RAM: shell history", lambda t, a: _v(t, a, r"bash")),
    "ram_network": ("RAM: network", lambda t, a: _v(t, a, r"sock|ip\.")),
    "ram_kernel": ("RAM: kernel and rootkit checks", lambda t, a: _v(t, a, r"modul|lsmod|check_|ebpf|tty")),
    "ram_injection": ("RAM: injected code", lambda t, a: _v(t, a, r"malfind")),
}


def _p(a, rx):
    return bool(re.search(rx, " ".join(str(a.get(k, "")) for k in ("path", "under", "name"))))


def _v(t, a, rx):
    return t == "memory" and bool(re.search(r"^linux\.(" + rx + ")", a.get("plugin", "")))


class Refused(Exception):
    pass


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


class CaseFile:
    def __init__(self, run_dir, cfg, role):
        self.dir, self.role = run_dir, role
        self.has_ram = bool(cfg.get("memory_image"))
        self.techniques = load_attack(cfg.get("attack_json"))
        os.makedirs(os.path.join(run_dir, "outputs"), exist_ok=True)
        self.path = os.path.join(run_dir, "case.json")
        self.log = os.path.join(run_dir, "tool_calls.jsonl")
        self.s = {"leads": [], "findings": [], "covered": {}, "histories": {}, "refused": [], "closed": {}, "summary": ""}
        if os.path.exists(self.path):
            self.s = json.load(open(self.path))
        self.n, self.last = 0, "0" * 64
        self.tools = {}
        if os.path.exists(self.log):
            for line in open(self.log):
                e = json.loads(line)
                self.n, self.last = self.n + 1, e["hash"]
                self.tools[e["id"]] = e

    def save(self):
        with open(self.path + ".tmp", "w") as f:
            json.dump(self.s, f, indent=1, ensure_ascii=False)
        os.replace(self.path + ".tmp", self.path)

    # ---------- log: each line contains the hash of the line before it ----------
    def record(self, tool, args, output, ok, seconds):
        self.n += 1
        cid = f"C{self.n:03d}"
        if ok:
            with open(os.path.join(self.dir, "outputs", cid + ".txt"), "w") as f:
                f.write(output)
        e = {"id": cid, "time": iso(time.time()), "role": self.role, "tool": tool, "args": args, "ok": ok,
             "seconds": round(seconds, 1), "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
             "prev": self.last}
        if not ok:
            e["error"] = output[:400]
        e["hash"] = chain_hash(e)
        self.last = e["hash"]
        self.tools[cid] = e
        with open(self.log, "a") as f:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
        return cid

    def cover(self, tool, args, output, ok):
        # A failed try counts as "tried" (marked failed), so a broken plugin cannot block the case.
        tag = f"C{self.n:03d}" + ("" if ok or "does not exist" in output else " (failed)")
        for k, (_, test) in AREAS.items():
            old = self.s["covered"].get(k)
            if test and test(tool, args) and (old is None or "failed" in old):
                self.s["covered"][k] = tag
        if tool == "list_histories":
            for l in output.split("\n"):
                m = re.match(r"size=(\d+) .* (/.*)$", l)
                if m and int(m[1]) > 1:
                    self.s["histories"].setdefault(m[2], False)
            self.s["covered"].setdefault("histories", tag)
        if tool in ("read_file", "file_strings") and args.get("path") in self.s["histories"]:
            self.s["histories"][args["path"]] = True
        self.save()

    def missing(self):
        m = [f"area not checked: {k} ({d})" for k, (d, _) in AREAS.items()
             if k not in self.s["covered"] and (self.has_ram or not k.startswith("ram_"))]
        m += [f"history file not read: {p}" for p, done in self.s["histories"].items() if not done]
        m += [f"lead still open: {l['id']} {l['question']}" for l in self.s["leads"] if l["status"] == "open"]
        return m

    # ---------- leads ----------
    def open_lead(self, question, why):
        l = {"id": f"L{len(self.s['leads']) + 1}", "question": question, "why": why, "by": self.role,
             "status": "open", "opened_after": f"C{self.n:03d}"}
        self.s["leads"].append(l)
        self.save()
        return f"{l['id']} opened"

    def close_lead(self, lead_id, status, conclusion, call_ids):
        l = next((x for x in self.s["leads"] if x["id"] == lead_id), None)
        if not l:
            raise Refused("unknown lead " + lead_id)
        bad = [c for c in call_ids if not self.tools.get(c, {}).get("ok")]
        if not call_ids or bad:
            raise Refused("give the ids of real successful tool calls that answer this lead" + (f" (bad: {bad})" if bad else ""))
        l.update(status=status, conclusion=conclusion, calls=call_ids)
        self.save()
        return f"{lead_id} closed: {status}"

    # ---------- findings ----------
    def check_evidence(self, evidence):
        if not evidence:
            raise Refused("a finding needs at least one evidence item {call_id, quote}")
        for e in evidence:
            cid, q = e.get("call_id", ""), norm(e.get("quote", ""))
            if not self.tools.get(cid, {}).get("ok"):
                raise Refused(f"{cid}: no successful tool call has this id")
            if LABEL in q:
                raise Refused("the quote uses a hidden label. Quote the behaviour instead.")
            if len(q) < 12:
                raise Refused("quote too short (12 characters minimum)")
            with open(os.path.join(self.dir, "outputs", cid + ".txt")) as f:
                lines = [norm(x) for x in f]
            if not any(q in x for x in lines):
                raise Refused(f"this quote is NOT in the output of {cid}: {q[:150]!r}. "
                              "Copy one exact piece of ONE line. Do not write it from memory.")

    def submit(self, a, finding_id=None):
        try:
            self.check_evidence(a["evidence"])
            t = a["technique_id"].strip().upper()
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", t):
                raise Refused("technique_id must look like T1234 or T1234.001")
            if self.techniques and t not in self.techniques:
                raise Refused(f"{t} is not an active technique in MITRE ATT&CK. Use attack_lookup.")
            same = next((f for f in self.s["findings"] if f["technique_id"] == t and f["status"] != "rejected"
                         and f["id"] != finding_id), None)
            if same:
                raise Refused(f"{same['id']} already covers {t}. Use update_finding to add evidence to it.")
            src = {self.tools[e["call_id"]]["tool"] + str(self.tools[e["call_id"]]["args"].get("path") or
                   self.tools[e["call_id"]]["args"].get("plugin") or "") for e in a["evidence"]}
            if a["confidence"] == "high" and len(src) < 2:
                raise Refused("high confidence needs two different sources (for example audit log AND the file itself). "
                              "Find a second source or use medium.")
        except Refused as r:
            self.s["refused"].append({"by": self.role, "title": a.get("title"), "technique_id": a.get("technique_id"),
                                      "reason": str(r), "after": f"C{self.n:03d}",
                                      "bad_quote": "NOT in the output" in str(r) or "no successful tool call" in str(r)})
            self.save()
            raise
        f = {k: a[k] for k in ("title", "what_happened", "time_utc", "confidence", "innocent_explanation", "evidence")}
        f["technique_id"], f["technique_name"] = t, (self.techniques or {}).get(t, a.get("technique_name", ""))
        if finding_id:
            old = next((x for x in self.s["findings"] if x["id"] == finding_id), None)
            if not old:
                raise Refused("unknown finding " + finding_id)
            old.setdefault("versions", []).append({k: v for k, v in old.items() if k != "versions"})
            old.pop("review", None)  # a changed finding must be reviewed again
            old.update(f, status="revised")
            fid = finding_id
        else:
            fid = f"F{len(self.s['findings']) + 1}"
            self.s["findings"].append({"id": fid, **f, "status": "submitted"})
        self.save()
        return f"{fid} accepted: every quote was found in the real tool output"

    def review(self, finding_id, verdict, reason, call_ids):
        f = next((x for x in self.s["findings"] if x["id"] == finding_id), None)
        if not f:
            raise Refused("unknown finding " + finding_id)
        mine = [c for c in call_ids if self.tools.get(c, {}).get("ok") and self.tools[c]["role"] == "reviewer"]
        if not mine:
            raise Refused("check the evidence yourself first: give at least one of YOUR OWN tool call ids")
        f["review"] = {"verdict": verdict, "reason": reason, "calls": mine}
        f["status"] = {"confirm": "confirmed", "downgrade": "downgraded", "reject": "rejected"}[verdict]
        if verdict == "downgrade":
            f["confidence"] = "low" if f["confidence"] in ("medium", "low") else "medium"
        self.save()
        return f"{finding_id}: {f['status']}"

    def answer(self, answer, can_prove, evidence):
        """answer to a question of the analyst, after the investigation"""
        if can_prove not in ("yes", "no"):
            raise Refused("can_prove must be yes or no")
        if can_prove == "yes":
            self.check_evidence(evidence)
        elif evidence:
            raise Refused("with can_prove=no, leave evidence empty")
        self.s.setdefault("answers", []).append({"answer": answer, "proven": can_prove == "yes", "evidence": [
            {"quote": e["quote"], "tool": self.tools[e["call_id"]]["tool"], "args": self.tools[e["call_id"]]["args"]} for e in evidence]})
        self.save()
        return "Answer saved. Stop now and say 'done'."

    def finish(self, summary):
        if self.role == "reviewer":
            todo = [f"finding not reviewed: {f['id']} {f['title']}" for f in self.s["findings"]
                    if f["status"] in ("submitted", "revised") and "review" not in f]
        else:
            todo = self.missing()
            if not self.s["findings"]:
                todo.append("no finding submitted")
        if todo:
            raise Refused("NOT FINISHED. Do this first:\n- " + "\n- ".join(todo))
        phase = os.environ.get("DFIR_PHASE", self.role)
        self.s["closed"][phase] = f"C{self.n:03d}"
        self.s["summary" if self.role == "investigator" else "review_summary"] = summary
        self.save()
        return "Phase closed. Stop now and say 'done'."

    def view(self):
        s = {"areas_covered": list(self.s["covered"]), "still_to_do": self.missing(),
             "leads": self.s["leads"], "findings": [{k: v for k, v in f.items() if k != "versions"} for f in self.s["findings"]]}
        return json.dumps(s, indent=1, ensure_ascii=False)


def chain_hash(e):
    return hashlib.sha256(json.dumps({k: v for k, v in e.items() if k != "hash"}, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_attack(path):
    """MITRE ATT&CK names. Optional: without the file, only the ID format is checked."""
    path = os.path.expanduser(path or "")
    if not os.path.isfile(path):
        return None
    out = {}
    for o in json.load(open(path)).get("objects", []):
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    out[r["external_id"]] = o["name"]
    return out or None
