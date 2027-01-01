"""Read-only forensic tools. This is the ONLY way the AI can touch the evidence.

There is no shell here and no write function. Every tool returns plain text.
Paths are resolved inside the evidence folder, so a link such as /etc/x -> /root/y
can never lead the agent to the analyst's own machine.
"""
import base64, binascii, datetime as dt, errno, fnmatch, gzip, hashlib, json, os, re
import shutil, stat as st, struct, subprocess, time, urllib.parse

UTC = dt.timezone.utc


class ToolError(Exception):
    pass


# ---------- blinding: hide test-framework labels so the agent must use behaviour ----------
LABEL = "[LABEL-HIDDEN]"
_LABELS = re.compile(
    r"(?<![0-9A-Za-z])T1\d{3}(?:\.\d{3})?(?![0-9A-Za-z])"
    r"|invoke-atomic\w*|atomic[-_ ]?red[-_ ]?team|atomicredteam|atomicsfolder|atomics|atomictest\w*"
    r"|atomic(?=[-_ ]?test)|red-?canary(?:co)?", re.I)


# password hashes (/etc/shadow) must never reach the AI, the log or the web page
_HASH = re.compile(r"\$(?:y|gy|7|6|5|1|2[abxy])\$[^\s:]{8,}")


def blind(text):
    return _LABELS.sub(LABEL, _HASH.sub("[PASSWORD-HASH-HIDDEN]", text))


# ---------- time ----------
def parse_time(s):
    if s in (None, ""):
        return None
    s = str(s).strip().replace("Z", "+00:00")
    if re.fullmatch(r"\d{9,11}(\.\d+)?", s):
        return float(s)
    try:
        d = dt.datetime.fromisoformat(s)
    except ValueError:
        raise ToolError(f"bad time '{s}'. Use UTC like 2026-01-31T14:05:00")
    return (d if d.tzinfo else d.replace(tzinfo=UTC)).timestamp()


def iso(t):
    return dt.datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _printable(b):
    s = b.decode("utf-8", "replace")
    return "".join(c if c in "\n\t" or c.isprintable() else "." for c in s)


SYSCALLS = {"59": "execve", "322": "execveat", "257": "openat", "2": "open", "263": "unlinkat", "87": "unlink",
            "90": "chmod", "91": "fchmod", "268": "fchmodat", "452": "fchmodat2", "92": "chown", "94": "lchown",
            "260": "fchownat", "280": "utimensat", "235": "utimes", "132": "utime", "261": "futimesat",
            "82": "rename", "264": "renameat", "316": "renameat2", "42": "connect", "41": "socket", "49": "bind",
            "105": "setuid", "113": "setreuid", "117": "setresuid", "101": "ptrace", "175": "init_module",
            "313": "finit_module", "176": "delete_module", "88": "symlink", "86": "link", "76": "truncate",
            "77": "ftruncate", "85": "creat", "83": "mkdir", "84": "rmdir", "165": "mount"}

VOL_PLUGINS = ["linux.pslist", "linux.pstree", "linux.psaux", "linux.psscan", "linux.bash", "linux.envars",
               "linux.sockstat", "linux.sockscan", "linux.lsof", "linux.lsmod", "linux.hidden_modules",
               "linux.check_modules", "linux.check_syscall", "linux.check_creds", "linux.malfind",
               "linux.library_list", "linux.elfs", "linux.kmsg", "linux.capabilities", "linux.mountinfo",
               "linux.pagecache.Files", "linux.tty_check", "linux.keyboard_notifiers", "linux.boottime",
               "linux.netfilter", "linux.ip.Addr", "linux.ip.Link", "linux.ebpf", "linux.kthreads"]


class Evidence:
    def __init__(self, cfg, workdir):
        self.root = os.path.realpath(os.path.expanduser(cfg["evidence_root"]))
        self.mem = os.path.expanduser(cfg.get("memory_image") or "")
        self.vol = cfg.get("vol_command") or find_vol()
        self.vol = [os.path.expanduser(x) for x in self.vol]
        self.vol_timeout = int(cfg.get("vol_timeout_seconds", 1800))
        self.work = workdir                      # shared cache (index, volatility output)
        os.makedirs(workdir, exist_ok=True)
        self._audit = None
        self._index = None

    # ---------- safety ----------
    def is_read_only(self):
        if os.statvfs(self.root).f_flag & os.ST_RDONLY:
            return True
        try:  # open for writing but write nothing: a read-only mount answers EROFS
            os.close(os.open(os.path.join(self.root, "etc/passwd"), os.O_WRONLY))
        except OSError as e:
            return e.errno == errno.EROFS
        return False

    def resolve(self, path, follow_last=True):
        """Resolve like chroot(root): '..' and absolute links stay inside the evidence."""
        parts, done, hops = [p for p in str(path).split("/") if p], [], 0
        while parts:
            p = parts.pop(0)
            if p in (".", ""):
                continue
            if p == "..":
                done = done[:-1]
                continue
            cand = os.path.join(self.root, *done, p)
            if os.path.islink(cand) and (parts or follow_last):
                hops += 1
                if hops > 40:
                    raise ToolError("too many symbolic links")
                target = os.readlink(cand)
                if target.startswith("/"):
                    done = []
                parts = [x for x in target.split("/") if x] + parts
                continue
            done.append(p)
        return os.path.join(self.root, *done) if done else self.root

    def rel(self, real):
        r = os.path.relpath(real, self.root)
        return "/" if r == "." else "/" + r

    def _need(self, path):
        real = self.resolve(path)
        if not os.path.exists(real):
            raise ToolError(f"{path}: does not exist in the evidence")
        return real

    # ---------- files ----------
    def _line(self, real, s=None):
        s = s or os.lstat(real)
        link = " -> " + os.readlink(real) if st.S_ISLNK(s.st_mode) else ""
        return (f"{st.filemode(s.st_mode)} uid={s.st_uid} gid={s.st_gid} size={s.st_size} "
                f"mtime={iso(s.st_mtime)} ctime={iso(s.st_ctime)} {self.rel(real)}{link}")

    def list_dir(self, path):
        real = self._need(path)
        if not os.path.isdir(real):
            return self._line(real)
        out = []
        for n in sorted(os.listdir(real)):
            try:
                out.append(self._line(os.path.join(real, n)))
            except OSError as e:
                out.append(f"?? {n}: {e.strerror}")
        return "\n".join(out) or f"{path}: directory exists and is EMPTY"

    def file_info(self, path):
        real = self.resolve(path, follow_last=False)
        if not os.path.lexists(real):
            raise ToolError(f"{path}: does not exist in the evidence")
        out = [self._line(real)]
        s = os.lstat(real)
        if st.S_ISREG(s.st_mode):
            if s.st_size <= 200 * 1024 * 1024:
                h = hashlib.sha256()
                with open(real, "rb") as f:
                    head = f.read(16)
                    h.update(head)
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                out.append("sha256=" + h.hexdigest())
                kind = "ELF program" if head[:4] == b"\x7fELF" else "script" if head[:2] == b"#!" else "data/text"
                out.append(f"type={kind} first_bytes={head.hex()}")
            if s.st_mode & 0o6000:
                out.append("NOTE: setuid/setgid bit is set")
        if s.st_ctime - s.st_mtime > 30 * 86400:
            out.append("NOTE: mtime is much older than ctime. Normal for package files; "
                       "suspicious for user files (possible timestamp change).")
        return "\n".join(out)

    def _open(self, real):
        return gzip.open(real, "rb") if real.endswith(".gz") else open(real, "rb")

    def read_file(self, path, start_line=1, max_lines=200):
        real = self._need(path)
        if not os.path.isfile(real):
            raise ToolError(f"{path}: not a regular file")
        with self._open(real) as f:
            if b"\0" in f.read(4096):
                raise ToolError(f"{path} is binary. Use file_strings.")
            f.seek(0)
            out, n, start_line = [], 0, max(1, int(start_line))
            for raw in f:
                n += 1
                if start_line <= n < start_line + int(max_lines):
                    text = _printable(raw.rstrip(b"\n"))[:2000]
                    out.append(f"{path}:{n}: {text}")
        if n == 0:
            return f"{path}: file exists and is EMPTY (0 bytes)"
        return "\n".join(out + [f"-- {path}: {n} lines in total --"])

    def file_strings(self, path, contains=None, min_length=6):
        real = self._need(path)
        if not os.path.isfile(real):
            raise ToolError(f"{path}: not a regular file")
        with self._open(real) as f:
            data = f.read(50 * 1024 * 1024)
        rx = _regex(contains)
        out = []
        for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % max(4, int(min_length)), data):
            s = m.group().decode()
            if not rx or rx.search(s):
                out.append(f"{path}@{m.start()}: {s[:1000]}")
        return "\n".join(out) or "no matching strings"

    def search_text(self, pattern, path, ignore_case=True):
        _regex(pattern)
        real = self._need(path)
        cmd = ["grep", "-rnIP", "--no-messages", "-m", "200"] + (["-i"] if ignore_case else []) + ["-e", pattern, "--", real]
        env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8"}
        note = ""
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=240, env=env)
            data = p.stdout
            if p.returncode > 1 and not data and p.stderr:
                raise ToolError("search failed: " + _printable(p.stderr)[:300])
        except subprocess.TimeoutExpired as e:
            data, note = e.stdout or b"", "\nWARNING: search stopped after 240 s. Results are INCOMPLETE; use a smaller folder."
        out = []
        for line in data.split(b"\n"):
            if line:
                s = _printable(line)
                out.append((s[len(self.root):] if s.startswith(self.root) else s)[:1500])
        if os.path.isfile(real):
            out = [f"{path}:{x}" if not x.startswith("/") else x for x in out]
        return ("\n".join(out) or f"no match for {pattern!r} in {path}") + note

    # ---------- file index and timeline ----------
    def index(self):
        if self._index is None:
            key = self.root     # the key changes with the disk, so two cases never share an index
            for x in ("/etc/machine-id", "/var/log", "/var/log/wtmp"):
                f = self.root + x
                key += str(os.lstat(f).st_mtime if os.path.lexists(f) else "")
            key = hashlib.sha256(key.encode()).hexdigest()[:12]
            cache = os.path.join(self.work, f"index_{key}.jsonl")
            if not os.path.exists(cache):
                skip = {self.root + x for x in ("/proc", "/sys", "/dev")}
                with open(cache + ".tmp", "w") as f:
                    stack = [self.root]
                    while stack:
                        d = stack.pop()
                        try:
                            entries = list(os.scandir(d))
                        except OSError:
                            continue
                        for e in entries:
                            if e.path in skip:
                                continue
                            try:
                                s = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            f.write(json.dumps([os.fsencode(self.rel(e.path)).decode("utf-8", "replace"), s.st_mode,
                                                s.st_uid, s.st_size, s.st_mtime, s.st_ctime]) + "\n")
                            if e.is_dir(follow_symlinks=False):
                                stack.append(e.path)
                os.replace(cache + ".tmp", cache)
            with open(cache) as f:
                self._index = [json.loads(x) for x in f]
        return self._index

    def find_files(self, name="*", under="/", setuid_only=False, changed_after=None, changed_before=None):
        a, b = parse_time(changed_after), parse_time(changed_before)
        base = "/" + str(under).strip("/")
        out = []
        for p, mode, uid, size, mt, ct in self.index():
            if base != "/" and p != base and not p.startswith(base + "/"):
                continue
            if not fnmatch.fnmatch(os.path.basename(p).lower(), name.lower()):
                continue
            if setuid_only and not (st.S_ISREG(mode) and mode & 0o6000):
                continue
            if (a and ct < a) or (b and ct > b):
                continue
            out.append(f"{st.filemode(mode)} uid={uid} size={size} mtime={iso(mt)} ctime={iso(ct)} {p}")
        return "\n".join(sorted(out, key=lambda x: x.split(" ", 5)[-1])) or "no file matches"

    def file_timeline(self, start, end, under="/"):
        a, b = parse_time(start), parse_time(end)
        if a is None or b is None:
            raise ToolError("start and end are both required")
        base, ev = "/" + str(under).strip("/"), []
        for p, mode, uid, size, mt, ct in self.index():
            if base != "/" and p != base and not p.startswith(base + "/"):
                continue
            for t, k in ((mt, "mtime"), (ct, "ctime")):
                if a <= t <= b:
                    odd = " <-- mtime much older than ctime" if k == "ctime" and ct - mt > 30 * 86400 else ""
                    ev.append((t, f"{iso(t)} {k} {st.filemode(mode)} size={size} {p}{odd}"))
        return "\n".join(x for _, x in sorted(ev)) or "no file event in this window"

    def list_histories(self):
        """All command-history files of all users, for every shell and interpreter."""
        out = []
        for p, mode, uid, size, mt, ct in self.index():
            if not st.S_ISREG(mode) or not re.match(r"/(root|home/[^/]+|var/lib/[^/]+|tmp|srv|opt)/", p):
                continue
            if "/node_modules/" in p or "/site-packages/" in p:
                continue
            b = os.path.basename(p).lower()
            if re.search(r"(^\..*(hist|history)$|_history$|_history\.txt$|^\.histfile$|^fish_history$|^\.lesshst$|^\.viminfo$)", b):
                out.append(f"size={size} mtime={iso(mt)} ctime={iso(ct)} {p}")
        return "\n".join(sorted(out, key=lambda x: x.split()[-1])) or "no history file found"

    # ---------- audit log ----------
    def _load_audit(self):
        if self._audit is not None:
            return self._audit
        d = self._need("/var/log/audit")
        events = {}
        rx = re.compile(r"type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)")
        for fn in sorted(os.listdir(d)):
            if not fn.startswith("audit.log"):
                continue
            with self._open(os.path.join(d, fn)) as f:
                for raw in f:
                    m = rx.search(raw.decode("utf-8", "replace"))
                    if m:
                        events.setdefault((m[2], m[3]), []).append((m[1], m[4].rstrip("\n").replace("\x1d", " ")))
        self._audit = sorted(events.items(), key=lambda kv: (float(kv[0][0]), int(kv[0][1])))
        return self._audit

    @staticmethod
    def _audit_line(key, recs):
        t, eid = key
        d = {}
        paths, extra, cmd, title = [], [], "", ""
        for typ, body in recs:
            f = dict(re.findall(r"(\w[\w-]*)=(\"[^\"]*\"|'[^']*'|\S+)", body))
            g = lambda k: _unhex(f.get(k, ""))
            if typ == "SYSCALL":
                d = f
            elif typ == "EXECVE":
                args = re.findall(r"\ba(\d+)=(\"[^\"]*\"|\S+)", body)
                cmd = " ".join(_unhex(v) for _, v in sorted(args, key=lambda x: int(x[0])))
                if re.search(r"\ba\d+\[\d+\]=", body):
                    cmd += " " + "".join(v.strip('"') for v in re.findall(r"\ba\d+\[\d+\]=(\S+)", body))
            elif typ == "PROCTITLE":
                title = _unhex(f.get("proctitle", ""), True)
            elif typ == "PATH":
                paths.append(f"{g('name')}({f.get('nametype', '')},mode={f.get('mode', '-')})")
            elif typ == "CWD":
                extra.append("cwd=" + g("cwd"))
            else:
                b = re.sub(r"\b(cmd|acct|exe|data)=([0-9A-F]{6,})\b", lambda m: f"{m[1]}={_unhex(m[2], True)}", body)
                extra.append(f"{typ}: {b}")
        out = [f"audit({t}:{eid}) {iso(float(t))}"]
        if d:
            sc = SYSCALLS.get(d.get("syscall", ""), d.get("syscall", "?"))
            out.append(f"{sc} success={d.get('success', '?')} exit={d.get('exit', '?')} key={_unhex(d.get('key', ''))} "
                       f"exe={_unhex(d.get('exe', ''))} pid={d.get('pid')} ppid={d.get('ppid')} "
                       f"auid={d.get('auid')} uid={d.get('uid')} euid={d.get('euid')} tty={d.get('tty')}")
        if cmd or title:
            out.append("cmd: " + (cmd or title))
        if paths:
            out.append("paths: " + "; ".join(paths))
        out += extra
        return " | ".join(out).replace("\n", "\\n")[:2500]

    def audit_search(self, start=None, end=None, contains=None, exclude=None, exec_only=False, summary=False):
        a, b, inc, exc = parse_time(start), parse_time(end), _regex(contains), _regex(exclude)
        out, counts = [], {}
        for key, recs in self._load_audit():
            t = float(key[0])
            if (a and t < a) or (b and t > b):
                continue
            if exec_only and not any(r[0] in ("EXECVE", "USER_CMD") for r in recs):
                continue
            line = self._audit_line(key, recs)
            if (inc and not inc.search(line)) or (exc and exc.search(line)):
                continue
            out.append(line)
            if summary:
                exe = re.search(r"exe=(\S+)", line)
                k = re.search(r"key=(\S+)", line)
                sig = (recs[0][0] if not k else "key=" + k[1], exe[1] if exe else "-")
                c = counts.setdefault(sig, [0, iso(t), ""])
                c[0] += 1
                c[2] = iso(t)
        if summary:
            head = [f"{len(out)} events in this selection. count | type or rule key | program | first | last"]
            return "\n".join(head + [f"{c[0]} | {s[0]} | {s[1]} | {c[1]} | {c[2]}"
                                     for s, c in sorted(counts.items(), key=lambda x: -x[1][0])])
        return "\n".join(out) or "no audit event matches"

    # ---------- journal, logins ----------
    def journal_search(self, start=None, end=None, contains=None, exclude=None):
        d = self._need("/var/log/journal")
        cmd = ["journalctl", "--directory", d, "--no-pager", "--utc", "-q", "-o", "short-iso"]
        for flag, v in (("--since", parse_time(start)), ("--until", parse_time(end))):
            if v is not None:
                cmd += [flag, "@" + str(int(v))]
        inc, exc, out = _regex(contains), _regex(exclude), []
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        except FileNotFoundError:
            raise ToolError("journalctl is not installed on this workstation")
        except subprocess.TimeoutExpired:
            raise ToolError("journal search took too long; give a shorter time window")
        for raw in p.stdout.split(b"\n"):
            s = _printable(raw)
            if s and (not inc or inc.search(s)) and not (exc and exc.search(s)):
                out.append(s[:1500])
        if not out and p.returncode:
            raise ToolError("journalctl: " + _printable(p.stderr)[:300])
        return "\n".join(out) or "no journal line matches"

    def login_history(self):
        kinds = {1: "RUNLEVEL", 2: "BOOT", 5: "INIT", 6: "LOGIN_WAIT", 7: "USER_LOGIN", 8: "LOGOUT/END"}
        out = []
        for path in ("/var/log/wtmp", "/var/log/wtmp.1", "/var/log/btmp"):
            real = self.resolve(path)
            if not os.path.isfile(real):
                out.append(f"{path}: not present")
                continue
            try:
                data = open(real, "rb").read()
            except OSError as e:
                out.append(f"{path}: cannot read ({e.strerror})")
                continue
            for i in range(0, len(data) - 383, 384):
                typ, pid, line, _id, user, host, _x, _y, _s, sec, _us = struct.unpack("<hxxi32s4s32s256shhiii", data[i:i + 348])
                c = lambda b: _printable(b.split(b"\0")[0])
                out.append(f"{path} {iso(sec & 0xffffffff)} {kinds.get(typ, typ)} user={c(user)} tty={c(line)} from={c(host)} pid={pid}")
        return "\n".join(out)

    # ---------- memory ----------
    def _vol_run(self, plugin):
        m = os.stat(self.mem)
        key = hashlib.sha256(f"{self.mem}{m.st_size}{m.st_mtime}".encode()).hexdigest()[:12]
        cache = os.path.join(self.work, f"vol_{key}_{plugin}.txt")
        if not os.path.exists(cache):
            if not self.vol:
                raise ToolError("Volatility was not found. Set vol_command in config.json")
            p = subprocess.run(self.vol + ["-q", "-f", self.mem, plugin], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=self.vol_timeout)
            if p.returncode:
                raise ToolError(f"{plugin} failed: " + _printable(p.stderr)[-600:])
            with open(cache + ".tmp", "wb") as f:
                f.write(p.stdout)
            os.replace(cache + ".tmp", cache)
        with open(cache, "rb") as f:
            return _printable(f.read())

    def memory(self, plugin, contains=None):
        if plugin not in VOL_PLUGINS:
            raise ToolError("plugin not allowed. Choose one of: " + ", ".join(VOL_PLUGINS))
        if not self.mem or not os.path.isfile(self.mem):
            raise ToolError("no memory image for this case")
        try:
            lines = [x for x in self._vol_run(plugin).split("\n") if x.strip()]
        except subprocess.TimeoutExpired:
            raise ToolError(f"{plugin} took too long. Try another plugin.")
        rx = _regex(contains)
        head = [i for i, x in enumerate(lines[:4]) if "\t" in x][:1]
        out = [x for i, x in enumerate(lines) if not rx or i in head or rx.search(x)]
        return f"[{plugin}]\n" + ("\n".join(out) if len(out) > (1 if head else 0) else "plugin ran: no (matching) row")

    # ---------- decode ----------
    @staticmethod
    def decode(text, encoding):
        t = text.strip()
        try:
            if encoding == "base64":
                b = base64.b64decode(t + "=" * (-len(t) % 4))
                if b[1:2] == b"\0":
                    return b.decode("utf-16-le", "replace")
            elif encoding == "hex":
                b = binascii.unhexlify(re.sub(r"\s|\\x|0x", "", t))
            elif encoding == "url":
                return urllib.parse.unquote(t)
            elif encoding == "epoch":
                return iso(float(t))
            else:
                raise ToolError("encoding must be base64, hex, url or epoch")
        except (ValueError, binascii.Error) as e:
            raise ToolError(f"cannot decode: {e}")
        return _printable(b.replace(b"\0", b" "))


def _regex(p):
    if not p:
        return None
    try:
        return re.compile(p, re.I)
    except re.error as e:
        raise ToolError(f"bad regular expression: {e}")


def _unhex(v, force=False):
    """audit writes text with spaces as hex; quoted text is already plain."""
    if v.startswith('"'):
        return v.strip('"')
    if re.fullmatch(r"(?:[0-9A-F]{2})+", v) and (force or len(v) >= 6 and re.search(r"20|2F|09|0A|[A-F]", v)):
        b = bytes.fromhex(v).replace(b"\0", b" ")
        if force or all(32 <= c or c in (9, 10) for c in b):
            return _printable(b)
    return v


def find_vol():
    for n in ("vol", "vol3", "volatility3"):
        if shutil.which(n):
            return [shutil.which(n)]
    base = os.path.expanduser("~/tools/vol3")
    for c in ("bin/vol", "venv/bin/vol", ".venv/bin/vol", "volatility3/venv/bin/vol"):
        if os.path.exists(os.path.join(base, c)):
            return [os.path.join(base, c)]
    for c in ("vol.py", "volatility3/vol.py"):
        if os.path.exists(os.path.join(base, c)):
            return ["python3", os.path.join(base, c)]
    return []
