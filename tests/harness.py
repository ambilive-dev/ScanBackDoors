# -*- coding: utf-8 -*-
"""Small helpers shared by the tests: run the CLI tools, run the GUI, read reports.

Everything runs against the sources in src/ exactly the way a user does: as a
separate python process, with the same command line. No internal function of the
tools is imported, so the tests keep working when the tools are refactored - and
they also cover argument parsing, exit codes and the report files.
"""

import atexit
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixtures_sites as fx  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, "src")
DATA = os.path.join(REPO, "data")
WHITELIST = os.path.join(DATA, "whitelist-known-clean.txt")

PYTHON = sys.executable
# SBD_DATA_DIR: the tools keep their data (rule cache, baselines, whitelist, signature
# releases) in one folder - a test run must never write into the developer's real
# ~/.scan_backdoors and never consume the real %TEMP% rule cache.
ENV = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PYTHONUNBUFFERED="1",
           SBD_DATA_DIR=os.path.join(fx.fixtures_root(), "data"))

# printed when a test file never reached the tool that needed it
AV_HINT = ("a test file disappeared or could not be read - real-time protection is "
           "quarantining it. All test data (sites, reports, quarantine copies) lives "
           "under one folder: add %s to your antivirus exclusions, or set "
           "SBD_FIXTURE_ROOT to an excluded folder." % os.path.join(tempfile.gettempdir(), "sbd-fixtures"))


def workdir(prefix):
    """Throw-away directory under the fixtures root.

    Every file a test produces - sites, reports, quarantine copies - lives under the
    single stable fixtures root, so an antivirus exclusion only ever has to cover
    that one folder.
    """
    return tempfile.mkdtemp(prefix=prefix, dir=fx.fixtures_root())


def workfile(prefix, suffix):
    """Temp file under the fixtures root (same reason as workdir())."""
    return tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=fx.fixtures_root())


def tool_path(script):
    return os.path.join(SRC, script)


def have_yara():
    """True when the optional yara-python is importable. It is never imported here:
    tests that install or run rule sets are skipped without it."""
    import importlib.util
    try:
        return importlib.util.find_spec("yara") is not None
    except (ImportError, ValueError):
        return False


def have_cryptography():
    """True when the optional 'cryptography' package is importable, i.e. whether a
    minisign signature can really be checked in this run. Never imported here."""
    import importlib.util
    try:
        return importlib.util.find_spec("cryptography") is not None
    except (ImportError, ValueError):
        return False


def data_dir():
    """The data folder the tools use under this harness (created when needed): the
    rule cache, the baseline cache, the GUI whitelist, the installed rule releases."""
    d = ENV["SBD_DATA_DIR"]
    if not os.path.isdir(d):
        os.makedirs(d)
    return d


def run(script, args, cwd=None, timeout=600, env=None):
    """Run src/<script> with args -> CompletedProcess-like (returncode, out, err)."""
    proc = subprocess.Popen(
        [PYTHON, "-u", tool_path(script)] + [str(a) for a in args],
        cwd=cwd or SRC, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        universal_newlines=True, encoding="utf-8", errors="replace",
        env=dict(ENV, **(env or {})))
    try:
        out, err = proc.communicate(timeout=timeout) if timeout else proc.communicate()
    except Exception:
        proc.kill()
        out, err = proc.communicate()
        raise
    return _Result(proc.returncode, out or "", err or "")


class _Result(object):
    def __init__(self, returncode, out, err):
        self.returncode = returncode
        self.out = out
        self.err = err

    def lines(self):
        return [ln.rstrip() for ln in (self.out or "").splitlines()]

    def markers(self, tag):
        """Payloads of the machine-readable '@@TAG ...' lines."""
        prefix = "@@%s " % tag
        return [ln[len(prefix):].strip() for ln in self.lines() if ln.startswith(prefix)]


def scan(site, *args, **kw):
    """Run the scanner with --json and return (result, parsed report)."""
    json_path = kw.pop("json", None)
    if json_path is None:
        fd, json_path = tempfile.mkstemp(suffix=".json", prefix="sbd-report-",
                                         dir=fx.fixtures_root())
        os.close(fd)
        os.remove(json_path)        # the scanner must create it; it creates no file on a startup error
    cmd = [site, "--no-progress", "--no-csv", "--workers", kw.pop("workers", "1"), "--json", json_path]
    cmd.extend(args)
    res = run("scan_backdoors.py", cmd, **kw)
    report = read_json(json_path) if os.path.isfile(json_path) else {}
    try:
        os.remove(json_path)
    except OSError:
        pass
    return res, report


def read_json(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8-sig"))


def read_csv(path):
    """[{header: value}] for a report written by either tool."""
    import csv
    with open(path, "rb") as f:
        raw = f.read().decode("utf-8-sig")
    return [dict(row) for row in csv.DictReader(raw.splitlines())]


def findings_by_path(report):
    """{'path/lower': {'verdict':.., 'signatures': [..]}} keyed by site-relative path."""
    out = {}
    for item in report.get("files", []):
        rel = (item.get("path") or "").replace("\\", "/").lower()
        out[rel] = {"verdict": item.get("verdict"),
                    "score": item.get("score"),
                    "signatures": [h.get("signature") or "" for h in item.get("hits", [])]}
    return out


def stats_of(report):
    return report.get("stats", {})


def bundle_version():
    ns = {}
    with open(os.path.join(SRC, "version.py"), encoding="utf-8") as f:
        exec(compile(f.read(), "version.py", "exec"), ns)
    return ns["VERSION"]


def bundle_min_scanner():
    ns = {}
    with open(os.path.join(SRC, "version.py"), encoding="utf-8") as f:
        exec(compile(f.read(), "version.py", "exec"), ns)
    return ns["MIN_SCANNER"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hashes(root):
    """{relative path: sha256} for everything under root - used to prove 'nothing changed'."""
    out = {}
    for base, _dirs, files in os.walk(root):
        for n in files:
            p = os.path.join(base, n)
            out[os.path.relpath(p, root).replace(os.sep, "/")] = sha256(p)
    return out


def clean_site(name="clean"):
    """The synthetic legitimate site."""
    return fx.build(name, planted=False)


def planted_site(case, name="planted", min_present=3):
    """The synthetic infected site: (path, samples that really exist, samples that vanished).

    Antivirus may delete a sample between writing it and scanning it. Too few
    survivors is an environment problem, so the test is skipped with instructions
    instead of failing with a misleading "the detector missed it".
    """
    site = fx.build(name, planted=True)
    present, vanished = fx.wait_readables(site, list(fx.PLANTED))
    if len(present) < min_present:
        raise unittest.SkipTest(
            "only %d of %d planted samples reached the scanner. %s"
            % (len(present), len(fx.PLANTED), AV_HINT))
    if vanished:
        sys.stderr.write("NOTE: %d planted sample(s) were removed by real-time protection: %s\n"
                         % (len(vanished), ", ".join(vanished)))
    return site, present, vanished


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


# Gui objects whose server is running and was never stopped. See _reap_guis().
_LIVE = set()


def kill_tree(proc):
    """End a process together with everything it started.

    Killing the GUI alone is not always enough: a scan job that was still running is a
    child of it (and with --workers a whole family), and a child does not die with its
    parent here - it would be the next orphan holding files and CPU. This is the same
    step the GUI itself takes for the scanner it runs (kill_tree in the GUI).
    """
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.call(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
    if proc.poll() is None:
        proc.kill()


def _reap_guis():
    """Last safety net: a test session must not end holding ports.

    A GUI server is a subprocess, so it outlives the test that started it as soon as
    one code path forgets to stop it - a failed start(), an assertion between start and
    stop, a Ctrl-C. Each one keeps 127.0.0.1:port busy for the rest of the developer's
    session, and the next run then finds its own default port taken. This runs at
    interpreter exit for whatever is still on the list.
    """
    for gui in list(_LIVE):
        try:
            gui.stop(ask=False)
        except Exception:
            pass


atexit.register(_reap_guis)


class Gui(object):
    """The GUI as a subprocess on a private port with a private settings file.

    HOME/USERPROFILE are redirected into a temporary directory, so a test run can
    never read or overwrite the developer's real ~/.scan_backdoors_gui.json.

    A started server is always taken back: stop() does it on the normal path, start()
    does it when it gives up waiting, and _reap_guis() catches anything that reached
    neither. That matters because a GUI left running keeps a port, and the GUI's own
    port fallback then moves the *next* server somewhere the harness cannot find it.
    """

    HEADER = {"Content-Type": "application/json", "X-Requested-With": "scan-backdoors-gui"}
    BANNER = re.compile(r"Open in your browser: http://127\.0\.0\.1:(\d+)/")

    def __init__(self, home, port=None):
        self.home = os.path.abspath(home)
        if not os.path.isdir(self.home):
            os.makedirs(self.home)
        self.port = port or free_port()
        self.proc = None
        self.env = dict(ENV, HOME=self.home, USERPROFILE=self.home,
                        APPDATA=os.path.join(self.home, "AppData"),
                        LOCALAPPDATA=os.path.join(self.home, "AppData", "Local"))

    # -- lifecycle ---------------------------------------------------------
    def start(self, wait=40):
        self.proc = subprocess.Popen(
            [PYTHON, "-u", tool_path("scan_backdoors_gui.py"), "--no-browser", "--port", str(self.port)],
            cwd=SRC, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, encoding="utf-8", errors="replace", env=self.env)
        self._lines = []
        self._reader = threading.Thread(target=self._pump)
        self._reader.daemon = True
        self._reader.start()
        deadline = time.time() + wait
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._close_pipe()
                raise RuntimeError("the GUI exited at once: %s" % (self.log() or "no output"))
            try:
                self.api("GET", "/api/ping")
                _LIVE.add(self)
                return self
            except Exception:
                time.sleep(0.25)
        # A server that answers nothing on the port it was asked for is almost always one
        # that moved on: --port N comes up as N+k whenever Windows refuses N (it reserves
        # wide ranges here) or another process holds it. Giving up must not leave it
        # running: it keeps that port for the rest of the session, and every later run
        # then fails for a reason that has nothing to do with what it is testing.
        served = self.served_port()
        detail = "the GUI did not answer on port %d within %ds" % (self.port, wait)
        if served and served != self.port:
            detail += " (it listens on %d instead)" % served
        # ask only when the banner names a port: the polite request has to reach this
        # server, and it is the GUI's own exit path that stops a running scan job first
        self.stop(ask=bool(served))
        raise RuntimeError(detail)

    def _pump(self):
        try:
            for line in self.proc.stdout:
                self._lines.append(line.rstrip())
        except Exception:
            pass

    def log(self):
        return "\n".join(getattr(self, "_lines", []))

    def served_port(self):
        """The port the server itself says it listens on: the requested one, or the one
        it fell back to. Everything addressed at the GUI (ping, shutdown) has to use it,
        because self.port is only what the test asked for."""
        for line in getattr(self, "_lines", []):
            match = self.BANNER.search(line)
            if match:
                return int(match.group(1))
        return None

    def stop(self, ask=True):
        """Make sure the server is gone: ask it to quit, kill it if asking does not work.

        `ask=False` skips the request and the ten seconds of waiting for it, for a server
        that never got a port at all: there is nothing to ask, and the address in self.port
        belongs to whoever else listens there.
        """
        _LIVE.discard(self)
        proc = self.proc
        if proc is not None and ask and proc.poll() is None:
            try:
                self.api("POST", "/api/shutdown", {}, port=self.served_port())
            except Exception:
                pass
            for _ in range(40):
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
        if proc is not None:
            if proc.poll() is None:
                kill_tree(proc)
            proc.wait()
        self._close_pipe()

    def _close_pipe(self):
        try:
            if self.proc and self.proc.stdout:
                self.proc.stdout.close()
        except Exception:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- HTTP --------------------------------------------------------------
    def api(self, method, path, body=None, raw=False, headers=None, port=None):
        """Call the server. `port` defaults to the one this object was asked to use;
        stop() passes the one the banner reported instead."""
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen
        heads = dict(self.HEADER)
        heads.update(headers or {})
        req = Request("http://127.0.0.1:%d%s" % (port or self.port, path),
                      data=(json.dumps(body).encode("utf-8") if body is not None else None),
                      headers=heads, method=method)
        try:
            with urlopen(req, timeout=60) as resp:
                data = resp.read()
                return data if raw else json.loads(data.decode("utf-8"))
        except HTTPError as e:
            data = e.read()
            if raw:
                return data
            try:
                parsed = json.loads(data.decode("utf-8"))
            except ValueError:
                parsed = {"error": data.decode("utf-8", "replace")}
            parsed["_status"] = e.code
            raise ApiError(parsed)

    def settings(self):
        return self.api("GET", "/api/settings")["settings"]

    def wait_scan(self, timeout=120, expect_done=True):
        """Poll /api/state until the job is not running; return the state."""
        deadline = time.time() + timeout
        state = {}
        while time.time() < deadline:
            state = self.api("GET", "/api/state")
            status = (state.get("status") or "")
            if expect_done and ("Finished" in status or "error" in status.lower() or "stopped" in status.lower()):
                return state
            if not expect_done and status:
                return state
            time.sleep(0.3)
        raise RuntimeError("the GUI job did not finish in %ds (status=%r)" % (timeout, state.get("status")))

    def findings(self):
        data = self.api("GET", "/api/findings?since=0")
        return data.get("rows") or []


class ApiError(Exception):
    def __init__(self, payload):
        Exception.__init__(self, payload.get("error", str(payload)))
        self.payload = payload
        self.status = payload.get("_status")
