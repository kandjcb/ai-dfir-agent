#!/usr/bin/env python3
"""python3 tests/test_all.py   -> tests every part except the AI model itself"""
import glob, hashlib, http.client, json, os, re, subprocess, sys, tempfile, threading, time, unittest, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
sys.path[:0] = [TOP, HERE]
from dfir.evidence import LABEL, Evidence, ToolError, blind
from dfir.server import CASE, TOOLS, Server
from evaluate import score
from fake_case import build
from run import load_cfg
from verify import verify


class Tools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.cfg = load_cfg(build(cls.d))
        cls.e = Evidence(cls.cfg, cls.cfg["cache_dir"])

    def test_paths_stay_inside_evidence(self):
        self.assertIn("svc_backup", self.e.read_file("/tmp/link"))
        for p in ("/tmp/escape", "../../../../etc/hostname", "/../../proc/self/environ"):
            with self.assertRaises(ToolError):
                self.e.read_file(p)

    def test_audit_is_joined_and_decoded(self):
        t = self.e.audit_search(contains="chmod 4755")
        self.assertIn("cmd: bash -c chmod 4755 /var/tmp/.c/sync", t)
        self.assertIn("2026-01-01T12:01:30Z", t)
        self.assertIn("4 events", self.e.audit_search(summary=True))
        self.assertEqual(1, len(self.e.audit_search(start="2026-01-01T12:00:30", end="2026-01-01T12:01:10").split("\n")))

    def test_files(self):
        self.assertIn(".python_history", self.e.list_histories())
        self.assertIn("/var/tmp/.c/sync", self.e.find_files(setuid_only=True))
        self.assertIn("setuid", self.e.file_info("/var/tmp/.c/sync"))
        self.assertIn("203.0.113.9", self.e.file_strings("/var/tmp/.c/sync"))
        self.assertIn("/etc/cron.d/sync:1:", self.e.search_text("var/tmp", "/etc"))
        self.assertIn("/etc/cron.d/sync:1:", self.e.search_text("var/tmp", "/etc/cron.d/sync"))
        self.assertIn("mtime much older", self.e.file_timeline("2026-02-01", "2099-01-01"))
        self.assertIn("BOOT", self.e.login_history())
        self.assertIn("EMPTY", self.e.read_file("/home/ana/.sh_history"))

    def test_option_injection(self):
        self.assertIn("no match", self.e.search_text("--file=/etc/passwd", "/etc"))
        with self.assertRaises(ToolError):
            self.e.memory("linux.pslist --dump")

    def test_decode(self):
        self.assertEqual("whoami", self.e.decode("d2hvYW1p", "base64"))
        self.assertEqual("id -u", self.e.decode("6964202d75", "hex"))

    def test_blinding(self):
        t = blind("/opt/AtomicRedTeam/atomics/T1053.003/a.sh 20260101T1053 T1548 Invoke-AtomicTest")
        self.assertNotRegex(t, r"(?i)atomic|T1053\.003|T1548")
        self.assertIn("20260101T1053", t)

    def test_password_hash_hidden(self):
        t = blind("/etc/shadow:1: ana:$y$j9T$abcDEF123456$zyxWVU987654:20000:0:99999:7:::")
        self.assertNotIn("zyxWVU", t)
        self.assertIn("ana:[PASSWORD-HASH-HIDDEN]:20000", t)

    def test_no_write_or_shell_tool(self):
        self.assertFalse([t for t in [*TOOLS, *CASE] if re.search("write|delete|shell|exec$|bash|python", t)])

    def test_writable_evidence_refused(self):
        with self.assertRaises(SystemExit):
            Server({**self.cfg, "allow_writable_test_evidence": False}, tempfile.mkdtemp(), "investigator")

    def test_bad_arguments(self):
        s = Server(self.cfg, tempfile.mkdtemp(), "investigator")
        for n, a in (("read_file", {}), ("read_file", {"path": "/etc/passwd", "x": 1}), ("review_finding", {}), ("memory", {"plugin": "windows.x"})):
            self.assertTrue(s.call(n, a)[1])


class FullRun(unittest.TestCase):
    def test_pipeline(self):
        d = tempfile.mkdtemp()
        conf = build(d)
        os.makedirs(d + "/bin")
        os.symlink(HERE + "/fake_claude.py", d + "/bin/claude")
        env = {**os.environ, "PATH": d + "/bin:" + os.environ["PATH"]}
        run = d + "/run"
        code = ("import sys;sys.path.insert(0,%r);import run,json;c=run.load_cfg(%r);json.dump(c,open(%r,'w'));"
                "sys.exit(not run.investigate(c,%r,%r))") % (TOP, conf, d + "/full.json", d + "/full.json", run)
        p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        self.assertEqual(0, p.returncode, p.stdout + p.stderr)
        self.assertIn("NOT FINISHED", p.stdout)
        case = json.load(open(run + "/case.json"))
        self.assertEqual({"F1": "confirmed", "F2": "confirmed", "F3": "rejected", "F4": "confirmed"}, {f["id"]: f["status"] for f in case["findings"]})
        self.assertEqual(4, len(case["closed"]))
        s, missed, extra = score(run, {"strict": ["T1136.001", "T1105"], "extra": ["T1033", "T1053.003"]})
        self.assertEqual((1.0, .75, 1, 0, ["T1053.003"]), (s["recall strict"], s["recall extended"], s["invented quotes stopped by the tool"],
                         s["final findings with a quote not on the evidence"], missed))
        page = open(run + "/report.html").read()
        self.assertNotIn("final <b>story", page)
        self.assertNotIn("/*SAVED_RUN*/null", page)
        self.assertEqual("done", json.load(open(run + "/status.json"))["state"])
        # change the evidence -> the verifier must notice
        cfg = load_cfg(conf)
        log = cfg["evidence_root"] + "/var/log/audit/audit.log"
        t = open(log).read()
        open(log, "w").write(t.replace('"svc_backup"', '"other_name"').replace(b"svc_backup".hex().upper(), b"other_name".hex().upper()))
        self.assertFalse(verify(cfg, run)["findings"][0]["verified"])
        # change the action log -> the verifier must notice
        t = open(run + "/tool_calls.jsonl").read()
        open(run + "/tool_calls.jsonl", "w").write(t.replace("/etc/cron.d/sync", "/etc/cron.d/none"))
        self.assertFalse(verify(cfg, run)["log_not_changed"])
        self.assertTrue(glob.glob(run + "/stream_*.jsonl"))
        self.last = run


def fake_attack(path):
    """a tiny file in the same format as the MITRE one"""
    t = lambda i, n, k: {"type": "attack-pattern", "id": "ap--" + i, "name": n, "kill_chain_phases": [{"phase_name": x} for x in k],
                         "external_references": [{"source_name": "mitre-attack", "external_id": i}]}
    g = lambda n: {"type": "intrusion-set", "id": "g--" + n, "name": n}
    u = lambda n, i: {"type": "relationship", "relationship_type": "uses", "source_ref": "g--" + n, "target_ref": "ap--" + i}
    json.dump({"objects": [{"type": "x-mitre-collection", "x_mitre_version": "20.1"}, t("T1136.001", "Local Account", ["persistence"]),
               t("T1105", "Ingress Tool Transfer", ["command-and-control"]), t("T1566", "Phishing", ["initial-access"]),
               t("T1033", "System Owner/User Discovery", ["discovery"]), t("T1053.003", "Cron", ["execution", "persistence"]),
               g("GroupA"), g("GroupB"), u("GroupA", "T1105"), u("GroupA", "T1033"), u("GroupB", "T1105"), u("GroupB", "T1566")]}, open(path, "w"))


class WebApp(unittest.TestCase):
    """starts the app, presses Start, follows the run, then makes the zip"""
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer
        from app import App, handler
        d = cls.d = tempfile.mkdtemp()
        conf = build(d)
        c = json.load(open(conf))
        fake_attack(d + "/attack.json")
        c.update(memory_sha256=hashlib.sha256(b"x").hexdigest(), disk_image=d + "/none.E01", attack_json=d + "/attack.json", ground_truth=d + "/truth.json")
        json.dump({"strict": ["T1136.001", "T1105"], "extra": ["T1033"]}, open(d + "/truth.json", "w"))
        json.dump(c, open(conf, "w"))
        os.makedirs(d + "/bin")
        os.symlink(HERE + "/fake_claude.py", d + "/bin/claude")
        cls.path, os.environ["PATH"] = os.environ["PATH"], d + "/bin:" + os.environ["PATH"]
        cls.app = App(conf, d + "/runs")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(cls.app))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        os.environ["PATH"] = cls.path
        cls.srv.shutdown()
        cls.srv.server_close()

    def ask(self, method, path, body=None, **head):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=20)
        c.request(method, path, body=body, headers=head)
        r = c.getresponse()
        t = r.read().decode()
        return r.status, json.loads(t) if t.startswith("{") else t

    def test_app(self):
        me = {"X-Agent-App": "1"}
        self.assertEqual(403, self.ask("POST", "/api/start")[0])                       # another web site cannot press Start
        self.assertEqual(403, self.ask("GET", "/api/info", Host="evil.example")[0])
        self.assertEqual(400, self.ask("GET", "/api/run?id=../../etc")[0])
        rid = self.ask("POST", "/api/start", **me)[1]["id"]
        self.assertIn("already running", self.ask("POST", "/api/start", **me)[1]["error"])
        for _ in range(120):
            r = self.ask("GET", "/api/run?id=" + rid)[1]
            if r["status"]["state"] != "running":
                break
            time.sleep(.5)
        self.assertEqual("done", r["status"]["state"], open(f"{self.d}/runs/{rid}/app_log.txt").read())
        self.assertEqual(["1_investigate", "2_review", "3_answer_review", "4_final_review", "5_verify"],
                         [e["phase"] for e in r["events"] if e["kind"] == "phase"])
        self.assertTrue(any(e["kind"] == "result" and "NOT in the output" in e["text"] for e in r["events"]))
        self.assertEqual(3, len([f for f in r["case"]["findings"] if f["status"] != "rejected"]))
        self.assertEqual(("GroupA", 2), (r["attack"]["groups"][0]["name"], len(r["attack"]["groups"][0]["common"])))
        self.assertEqual([], r["score"]["missed"])
        self.assertEqual([], self.ask("GET", f"/api/run?id={rid}&after={r['events_total']}")[1]["events"])
        self.assertIn("useradd", self.ask("GET", f"/api/output?id={rid}&call=C001")[1]["text"])
        self.assertEqual(400, self.ask("GET", f"/api/output?id={rid}&call=../case")[0])
        self.assertEqual("agent-dfir " + rid, json.load(open(f"{self.d}/runs/{rid}/navigator_layer.json"))["name"])
        # a question after the investigation: the invented proof is refused, the real one is kept, the first log is untouched
        log = open(f"{self.d}/runs/{rid}/tool_calls.jsonl").read()
        self.assertEqual(400, self.ask("POST", "/api/ask?id=" + rid, json.dumps({"question": " "}), **me)[0])
        self.assertEqual(200, self.ask("POST", "/api/ask?id=" + rid, json.dumps({"question": "--help <b>download</b>?"}), **me)[0])
        self.assertEqual(200, self.ask("POST", "/api/integrity?id=" + rid, **me)[0])
        for _ in range(60):
            r = self.ask("GET", "/api/run?id=" + rid)[1]
            if r["chat"]["state"] != "running" and r["integrity"]["state"] != "running":
                break
            time.sleep(.3)
        a = r["chat"]["items"][0]
        self.assertEqual(("--help <b>download</b>?", True, "audit_search"), (a["question"], a["proven"], a["evidence"][0]["tool"]))
        self.assertEqual(log, open(f"{self.d}/runs/{rid}/tool_calls.jsonl").read())
        self.assertEqual([None, True], [x["same"] for x in r["integrity"]["items"]])
        import package
        names = zipfile.ZipFile(package.main([f"{self.d}/runs/{rid}"], self.d + "/hand_in.zip", self.app.config)).namelist()
        self.assertIn(f"agent-dfir/runs/{rid}/report.html", names)
        self.assertFalse([n for n in names if re.search(r"outputs/|stream_|mcp_|cache/|app_log", n)])
        self.assertIn(f"agent-dfir/runs/{rid}/chat/chat.json", names)
        json.dump({"state": "done", "items": [], "note": "$y$j9T$abcDEF123456$zyxWVU987654"}, open(f"{self.d}/runs/{rid}/integrity.json", "w"))
        with self.assertRaises(SystemExit):
            package.main([f"{self.d}/runs/{rid}"], self.d + "/bad.zip", self.app.config)

    def test_killed_run_is_shown_as_stopped(self):
        from dfir.snapshot import status
        d = tempfile.mkdtemp()
        json.dump({"state": "running", "phase": "2_review", "note": "", "pid": 2 ** 22 + 5}, open(d + "/status.json", "w"))
        self.assertEqual("stopped", status(d)["state"])


if __name__ == "__main__":
    unittest.main(verbosity=2, warnings="ignore")
