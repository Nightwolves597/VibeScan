"""VibeScan desktop app.

Starts the local VibeScan backend (run.ps1 -NoBrowser, hidden) and shows the UI in its own native window
(Edge WebView2 through pywebview). Closing the window stops the backend this app started.
Run it with the backend's pythonw.exe; the Desktop and Start menu shortcuts do that.
"""

from __future__ import annotations

import ctypes
import html
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
REPO = APP_DIR.parent
DATA = REPO / "data"
LOGS = DATA / "logs"
APP_LOG = LOGS / "desktop-app.log"
RUN_LOG = LOGS / "desktop-run.log"
ICON = APP_DIR / "vibescan.ico"
RUN_PS1 = REPO / "run.ps1"
PYTHON = REPO / "backend" / ".venv" / "Scripts" / "python.exe"
TITLE = "VibeScan"
PORTS = range(8000, 8011)
OLLAMA = "http://127.0.0.1:11434"
CREATE_NO_WINDOW = 0x08000000
START_TIMEOUT = 240

# localhost only, never through a system proxy
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class State:
    proc: subprocess.Popen | None = None
    run_log = None


def log(msg: str) -> None:
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        with APP_LOG.open("a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def get_json(url: str, timeout: float = 1.5):
    with _OPENER.open(url, timeout=timeout) as r:
        return json.load(r)


def is_vibescan(port: int) -> bool:
    try:
        doc = get_json(f"http://127.0.0.1:{port}/api/health")
        return isinstance(doc, dict) and "db" in doc and "semgrep" in doc
    except Exception:
        return False


def find_running() -> int | None:
    for p in PORTS:
        if is_vibescan(p):
            return p
    return None


def ollama_up() -> bool:
    try:
        get_json(f"{OLLAMA}/api/version", timeout=1.0)
        return True
    except Exception:
        return False


def ensure_ollama() -> None:
    """Start the installed Ollama if nothing answers, so AI explanations work. Never fatal."""
    if ollama_up():
        return
    if (REPO / ".tools" / "ollama" / "ollama.exe").exists():
        return  # setup installed a private Ollama; run.ps1 starts that one itself
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama"
    exe = local / "ollama.exe"
    if not exe.exists():
        return  # run.ps1 falls back to the private .tools\ollama, if setup installed one
    log("starting the installed Ollama (ollama serve)")
    try:
        subprocess.Popen([str(exe), "serve"], creationflags=CREATE_NO_WINDOW | 0x00000008,  # DETACHED_PROCESS
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    except OSError as exc:
        log(f"could not start Ollama: {exc}")
        return
    for _ in range(20):
        if ollama_up():
            return
        time.sleep(0.5)


def start_backend() -> subprocess.Popen:
    LOGS.mkdir(parents=True, exist_ok=True)
    State.run_log = RUN_LOG.open("w", encoding="utf-8", errors="replace")
    env = dict(os.environ, VIBESCAN_NO_PAUSE="1")
    ps = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    cmd = [str(ps), "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
           "-File", str(RUN_PS1), "-NoBrowser"]
    log("starting backend: " + " ".join(cmd))
    return subprocess.Popen(cmd, cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
                            stdout=State.run_log, stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW)


def wait_ready(proc: subprocess.Popen) -> int | None:
    deadline = time.time() + START_TIMEOUT
    while time.time() < deadline:
        port = find_running()
        if port:
            return port
        if proc.poll() is not None:
            log(f"run.ps1 exited early with code {proc.returncode}")
            return find_running()
        time.sleep(1)
    log("backend did not answer in time")
    return None


def stop_backend() -> None:
    proc = State.proc
    if proc is not None and proc.poll() is None:
        log(f"stopping backend (pid {proc.pid})")
        # run.ps1 keeps uvicorn (and an Ollama it started) in a job object; ending its tree stops them all.
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], creationflags=CREATE_NO_WINDOW,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if State.run_log:
        try:
            State.run_log.close()
        except OSError:
            pass


def tail(path: Path, n: int = 25) -> str:
    try:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-n:])
    except OSError:
        return "(no log yet)"


def connect() -> str:
    """Return the URL to show, starting the backend if needed; raises RuntimeError with a user message."""
    port = find_running()
    if port:
        log(f"reusing the VibeScan already running on port {port}")
        return f"http://127.0.0.1:{port}/"
    if not (REPO / ".setup-done").exists():
        raise RuntimeError("VibeScan is not set up yet. Run setup.cmd in the vibescan folder first.")
    ensure_ollama()
    State.proc = start_backend()
    port = wait_ready(State.proc)
    if not port:
        raise RuntimeError("The VibeScan backend did not start.")
    return f"http://127.0.0.1:{port}/"


# ------------------------------------------------------------------ window pieces

PAGE = """<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;height:100%;background:#141416;color:#e8e8ea;font-family:'Segoe UI',sans-serif}}
.wrap{{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;padding:24px;box-sizing:border-box}}
h1{{font-weight:500;font-size:22px;margin:0}} p{{color:#a0a0a8;margin:0;max-width:640px;text-align:center;line-height:1.6}}
.ring{{width:46px;height:46px;border:3px solid #2a2a30;border-top-color:#2bb5a0;border-radius:50%;animation:s 1s linear infinite}}
@keyframes s{{to{{transform:rotate(360deg)}}}}
pre{{background:#1d1d21;border:1px solid #2a2a30;border-radius:8px;padding:14px;max-width:880px;width:100%;
max-height:45vh;overflow:auto;font-size:12px;color:#c8c8cc;white-space:pre-wrap;box-sizing:border-box}}
</style></head><body><div class="wrap">{body}</div></body></html>"""

LOADING = PAGE.format(body='<div class="ring"></div><h1>Starting VibeScan</h1>'
                           '<p>Starting the local scanner and AI. This takes a few seconds.</p>')


def error_page(message: str) -> str:
    body = (f"<h1>VibeScan could not start</h1><p>{html.escape(message)}</p>"
            f"<pre>{html.escape(tail(RUN_LOG))}</pre>"
            f"<p>Full logs: {html.escape(str(LOGS))}</p>")
    return PAGE.format(body=body)


def set_window_icon() -> None:
    """Give our top-level windows the VibeScan icon (title bar and taskbar)."""
    if not ICON.exists():
        return
    try:
        user32 = ctypes.windll.user32
        user32.LoadImageW.restype = ctypes.c_void_p
        hicon_big = user32.LoadImageW(None, str(ICON), 1, 256, 256, 0x10)
        hicon_small = user32.LoadImageW(None, str(ICON), 1, 16, 16, 0x10)
        pid = os.getpid()
        found = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def cb(hwnd, _):
            owner = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(owner))
            if owner.value == pid and user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
                found.append(hwnd)
            return True

        for _ in range(20):
            found.clear()
            user32.EnumWindows(cb, 0)
            if found:
                break
            time.sleep(0.25)
        for hwnd in found:
            user32.SendMessageW(ctypes.c_void_p(hwnd), 0x0080, 1, ctypes.c_void_p(hicon_big))    # WM_SETICON big
            user32.SendMessageW(ctypes.c_void_p(hwnd), 0x0080, 0, ctypes.c_void_p(hicon_small))  # WM_SETICON small
    except Exception:
        log("could not set the window icon: " + traceback.format_exc(limit=1))


def message_box(text: str) -> None:
    try:
        ctypes.windll.user32.MessageBoxW(None, text, TITLE, 0x10)
    except Exception:
        pass


def import_webview():
    try:
        import webview  # noqa: F401
        return webview
    except ImportError:
        pass
    # setup.cmd's `uv sync` removes extra packages; put pywebview back once.
    uv = Path.home() / ".local" / "bin" / "uv.exe"
    uv_cmd = str(uv) if uv.exists() else shutil.which("uv")
    if uv_cmd and PYTHON.exists():
        log("pywebview missing; installing it")
        subprocess.run([uv_cmd, "pip", "install", "--python", str(PYTHON), "pywebview"],
                       creationflags=CREATE_NO_WINDOW, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import importlib
            importlib.invalidate_caches()
            import webview
            return webview
        except ImportError:
            pass
    return None


def run_with_webview(webview) -> None:
    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    window = webview.create_window(TITLE, html=LOADING, width=1360, height=880, min_size=(960, 640),
                                   background_color="#141416", text_select=True)

    def boot():
        set_window_icon()
        try:
            url = connect()
            log(f"showing {url}")
            window.load_url(url)
        except Exception as exc:
            log("start failed: " + traceback.format_exc())
            window.load_html(error_page(str(exc)))

    storage = DATA / "webview"
    storage.mkdir(parents=True, exist_ok=True)
    webview.start(boot, private_mode=False, storage_path=str(storage), gui="edgechromium")


def run_with_edge() -> None:
    """Fallback: Edge in app mode (its own window, no tabs or address bar)."""
    edge = None
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if base:
            cand = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if cand.exists():
                edge = cand
                break
    url = connect()
    if not edge:
        os.startfile(url)
        message_box("VibeScan is running in your browser. Close this box to stop it.")
        return
    profile = DATA / "edge-app"
    profile.mkdir(parents=True, exist_ok=True)
    log(f"pywebview unavailable; opening Edge app window for {url}")
    subprocess.run([str(edge), f"--app={url}", f"--user-data-dir={profile}", "--no-first-run",
                    "--window-size=1360,880"])


def main() -> None:
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("VibeScan.Desktop")
    except Exception:
        pass
    log("=== VibeScan desktop app starting ===")
    try:
        webview = import_webview()
        if webview is not None:
            try:
                run_with_webview(webview)
                return
            except Exception:
                log("pywebview failed: " + traceback.format_exc())
        run_with_edge()
    except RuntimeError as exc:
        message_box(f"{exc}\n\nLogs: {LOGS}")
    except Exception:
        log("fatal: " + traceback.format_exc())
        message_box(f"VibeScan hit an error. Details are in {APP_LOG}")
    finally:
        stop_backend()
        log("=== VibeScan desktop app closed ===")


if __name__ == "__main__":
    main()
