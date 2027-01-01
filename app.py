#!/usr/bin/env python3
"""The web app: python3 app.py   then open http://127.0.0.1:8000   (Python standard library only)

It starts the agent (run.py) and shows what it does. It listens on this computer only.
"""
import argparse, datetime as dt, json, os, re, signal, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from dfir.snapshot import _json, alive, snapshot, status
from run import load_cfg

RUNS = os.path.join(HERE, "runs")
LOCK = threading.Lock()


class Problem(Exception):
    pass


class App:
    def __init__(self, config, runs=RUNS):
        self.config, self.runs = os.path.abspath(config), runs
        self.cfg = load_cfg(self.config)
        self.procs, self.jobs, self.asking = {}, [], None
        os.makedirs(runs, exist_ok=True)

    def dir(self, rid):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", rid or "") or not os.path.isdir(os.path.join(self.runs, rid)):
            raise Problem("unknown investigation")
        return os.path.join(self.runs, rid)

    def list(self):
        for p in [*self.procs.values(), *self.jobs]:
            p.poll()
        out = []
        for n in sorted(os.listdir(self.runs), reverse=True):
            d = os.path.join(self.runs, n)
            if os.path.isfile(os.path.join(d, "status.json")):
                fs = _json(d, "case.json", {"findings": []})["findings"]
                out.append({"id": n, "state": status(d)["state"], "findings": sum(f["status"] != "rejected" for f in fs)})
        return out

    def info(self):
        c = self.cfg
        return {"runs": self.list(), "model": c["model"], "effort": c.get("effort", ""), "disk": c["evidence_root"],
                "ram": c.get("memory_image", ""), "disk_ok": os.path.isdir(os.path.join(os.path.expanduser(c["evidence_root"]), "etc")),
                "ram_ok": os.path.isfile(os.path.expanduser(c.get("memory_image") or "/none")), "ticket": open(c["ticket"], encoding="utf-8").read()}

    def launch(self, rid, action):
        with LOCK:
            if any(r["state"] == "running" for r in self.list()):
                raise Problem("An investigation is already running.")
            i = self.info()
            if not i["disk_ok"]:
                raise Problem(f"The evidence disk is not mounted ({i['disk']}). Mount it, then try again.")
            if self.cfg.get("memory_image") and not i["ram_ok"]:
                raise Problem(f"The RAM image is not there ({i['ram']}). Mount the shared folder, then try again.")
            d = os.path.join(self.runs, rid)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "app_log.txt"), "a") as log:
                p = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, "run.py"), action, d, "--no-check", "--config", self.config],
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, cwd=HERE)
            self.procs[rid] = p
            with open(os.path.join(d, "status.json"), "w") as f:
                json.dump({"state": "running", "phase": "1_investigate" if action == "investigate" else "", "note": "", "pid": p.pid}, f)
        return {"id": rid}

    def start(self):
        return self.launch(dt.datetime.now().strftime("%Y%m%d_%H%M%S"), "investigate")

    def resume(self, rid):
        d = self.dir(rid)
        if status(d)["state"] != "stopped":
            raise Problem("Only a stopped investigation can continue.")
        # stopped before the first tool call: nothing to continue from, so start it again in the same folder
        return self.launch(rid, "resume" if os.path.isfile(os.path.join(d, "case.json")) else "investigate")

    def stop(self, rid):
        d, p = self.dir(rid), self.procs.get(rid)
        if not p or p.poll() is not None:
            raise Problem("This investigation was not started from this page. Stop it with Ctrl+C in its terminal.")
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        s = _json(d, "status.json", {})
        s.update(state="stopped", note="stopped by the analyst")
        json.dump(s, open(os.path.join(d, "status.json"), "w"))
        return {"id": rid}

    def side_job(self, rid, args):
        d = self.dir(rid)
        if status(d)["state"] != "done":
            raise Problem("The investigation must be finished first.")
        log = open(os.path.join(d, "app_log.txt"), "a")
        p = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, "run.py"), args[0], d, *args[1:], "--config", self.config],
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, cwd=HERE)
        log.close()
        self.jobs.append(p)
        return p

    def ask(self, rid, question):
        question = " ".join(str(question).split())
        if not 3 <= len(question) <= 1000:
            raise Problem("Write a question (1000 characters at most).")
        with LOCK:
            if any(r["state"] == "running" for r in self.list()) or (self.asking and self.asking.poll() is None):
                raise Problem("The AI is already working. Wait for it to finish.")
            i = self.info()
            if not i["disk_ok"]:
                raise Problem(f"To answer, the AI must read the evidence. Mount the disk first ({i['disk']}).")
            self.asking = self.side_job(rid, ["ask", "--question=" + question])
        for _ in range(100):                                      # wait until the question is written down
            c = _json(self.dir(rid), "chat/chat.json", {})
            if c.get("pid") == self.asking.pid or self.asking.poll() is not None:
                break
            time.sleep(.1)
        return {"id": rid}

    def integrity(self, rid):
        with LOCK:
            x = _json(self.dir(rid), "integrity.json", {})
            if x.get("state") == "running" and alive(x.get("pid")):
                raise Problem("The check is already running.")
            p = self.side_job(rid, ["integrity"])
        for _ in range(100):
            if _json(self.dir(rid), "integrity.json", {}).get("pid") == p.pid or p.poll() is not None:
                break
            time.sleep(.1)
        return {"id": rid}

    def output(self, rid, call):
        if not re.fullmatch(r"C\d{3,5}", call or ""):
            raise Problem("unknown step")
        f = os.path.join(self.dir(rid), "outputs", call + ".txt")
        if not os.path.isfile(f):
            raise Problem("The full output of this step was not saved here.")
        t = open(f, encoding="utf-8").read(200001)
        return {"text": t[:200000] + ("\n[only the first 200,000 characters are shown]" if len(t) > 200000 else "")}


def handler(app):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, body, kind="application/json"):
            b = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            for k, v in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(b))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)

        def go(self, post):
            # only this computer: a web site cannot use the browser to reach the app
            if (self.headers.get("Host") or "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
                return self.reply(403, {"error": "local use only"})
            if post and self.headers.get("X-Agent-App") != "1":
                return self.reply(403, {"error": "not allowed"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if not post and u.path == "/":
                    return self.reply(200, open(os.path.join(HERE, "web", "index.html"), "rb").read(), "text/html")
                if not post and u.path == "/api/info":
                    return self.reply(200, app.info())
                if not post and u.path == "/api/run":
                    d = app.dir(q.get("id"))
                    app.list()
                    return self.reply(200, snapshot(app.cfg, d, max(0, int(q.get("after", 0)))))
                if not post and u.path == "/api/output":
                    return self.reply(200, app.output(q.get("id"), q.get("call")))
                if post and u.path == "/api/start":
                    return self.reply(200, app.start())
                if post and u.path == "/api/ask":
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > 20000:
                        raise Problem("The question is too long.")
                    return self.reply(200, app.ask(q.get("id"), json.loads(self.rfile.read(n) or b"{}").get("question", "")))
                if post and u.path in ("/api/stop", "/api/resume", "/api/integrity"):
                    return self.reply(200, getattr(app, u.path[5:])(q.get("id")))
                self.reply(404, {"error": "not found"})
            except (Problem, ValueError) as e:
                self.reply(400, {"error": str(e)})
            except BrokenPipeError:
                pass
            except Exception as e:
                self.reply(500, {"error": f"{type(e).__name__}: {e}"})

        def do_GET(self):
            self.go(False)

        def do_POST(self):
            self.go(True)
    return H


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--runs", default=RUNS)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), handler(App(a.config, os.path.abspath(a.runs))))
    print(f"Agent DFIR is ready: http://127.0.0.1:{a.port}   (Ctrl+C closes the page; a running investigation continues)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nclosed")
