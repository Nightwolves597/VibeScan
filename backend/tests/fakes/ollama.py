"""A fake Ollama server for tests (stdlib only, so `python -I tests/fakes/ollama.py` works).

Serves the endpoints VibeScan uses: /api/version, /api/tags, /api/ps, /api/show, /api/generate,
/api/pull and /api/chat. A chat reply is a script step (``Stream``, ``Stall``, ``Garbage`` ...)
taken from the FIFO queue filled by ``push()`` or, when the queue is empty, produced by the
responder. Binds 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

DIGEST_7B = "sha256:" + "7b" * 32
DIGEST_SMALL = "sha256:" + "15" * 32
DEFAULT_MODEL = "qwen2.5-coder:1.5b"


# ---- script steps ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Stream:
    """A normal reply: ``content`` split into ``chunks`` NDJSON lines, then a done line."""

    content: str
    chunks: int = 8
    delay_s: float = 0.0
    done_reason: str = "stop"
    prompt_eval_count: int = 400
    eval_count: int = 120
    prompt_eval_duration: int = 2_000_000_000
    eval_duration: int = 10_000_000_000


@dataclass(frozen=True)
class Stall:
    """One chunk, then silence for ``seconds`` (or until the server exits)."""

    seconds: float


@dataclass(frozen=True)
class Trickle:
    """One tiny chunk every ``interval_s``, never finishing (until the server exits)."""

    interval_s: float


@dataclass(frozen=True)
class Hang:
    """Accept the request and never answer (until the server exits)."""


@dataclass(frozen=True)
class HttpError:
    status: int = 500
    body: str = '{"error": "boom"}'


@dataclass(frozen=True)
class ErrorLine:
    """A 200 NDJSON stream whose only line is ``{"error": msg}``."""

    msg: str = "model crashed"


@dataclass(frozen=True)
class ToolCalls:
    """A reply that asks to call a tool (the client must refuse it)."""


@dataclass(frozen=True)
class Garbage:
    """A 200 reply that is not JSON at all."""

    data: bytes = b"<html>not json</html>"


@dataclass(frozen=True)
class Drop:
    """``after_chunks`` content lines, then the socket is closed mid-stream."""

    after_chunks: int = 1


Script = Stream | Stall | Trickle | Hang | HttpError | ErrorLine | ToolCalls | Garbage | Drop
Responder = Callable[[dict], Script]


@dataclass
class Seen:
    method: str
    path: str
    body: dict | None
    t_start: float
    t_end: float = 0.0


def tag(
    name: str,
    *,
    digest: str | None = None,
    size: int = 1_000_000_000,
    remote_model: str | None = None,
) -> dict:
    """One entry of ``/api/tags`` (digest defaults by tier: 7b vs everything else)."""
    if digest is None:
        digest = DIGEST_7B if ":7b" in name else DIGEST_SMALL
    entry: dict[str, Any] = {"name": name, "model": name, "digest": digest, "size": size}
    if remote_model is not None:
        entry["remote_model"] = remote_model
    return entry


# ---- responders --------------------------------------------------------------------------------

_REF_RE = re.compile(r"^REF (\d+): .* at lines (\d+)-(\d+)$", re.MULTILINE)


def _prompt_text(body: dict) -> str:
    messages = body.get("messages") or []
    return "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))


def _refs(body: dict) -> list[tuple[int, int, int]]:
    return [(int(r), int(a), int(b)) for r, a, b in _REF_RE.findall(_prompt_text(body))]


def _is_triage(body: dict) -> bool:
    fmt = body.get("format")
    return isinstance(fmt, dict) and fmt.get("required") == ["items"]


def _review_happy(refs: Sequence[tuple[int, int, int]]) -> dict:
    return {
        "notes": [
            {
                "ref": ref,
                "explanation": "This line passes outside input straight into the call.",
                "fix": "Pass the value as a parameter instead of building the string.",
            }
            for ref, _a, _b in refs
        ],
        "findings": [],
    }


def happy(body: dict) -> Stream:
    refs = _refs(body)
    if _is_triage(body):
        doc: dict = {
            "items": [
                {
                    "ref": ref,
                    "verdict": "likely_real",
                    "confidence": "medium",
                    "reason": "The value on this line reaches the query unchanged.",
                    "evidence_line": a,
                    "severity_change": "keep",
                    "severity_reason": "",
                }
                for ref, a, _b in refs
            ]
        }
    else:
        doc = _review_happy(refs)
    return Stream(json.dumps(doc))


def fabricating(body: dict) -> Stream:
    refs = _refs(body)
    if _is_triage(body):
        doc: dict = {
            "items": [
                {
                    "ref": ref,
                    "verdict": "likely_real",
                    "confidence": "medium",
                    "reason": "Same bug as in helpers.py line 900.",
                    "evidence_line": a + 500,
                    "severity_change": "keep",
                    "severity_reason": "",
                }
                for ref, a, _b in refs
            ]
        }
    else:
        doc = {
            "notes": [
                {
                    "ref": ref,
                    "explanation": "See helpers.py line 900.",
                    "fix": "Pass the value as a parameter instead of building the string.",
                }
                for ref, _a, _b in refs
            ],
            "findings": [
                {
                    "line_start": 1,
                    "line_end": 2,
                    "snippet": "this text is not in the file",
                    "category": "api_auth",
                    "severity": "medium",
                    "cwe": "CWE-306",
                    "title": "Made-up problem",
                    "explanation": "This describes code that is not in the file.",
                    "fix": "Nothing to change.",
                }
            ],
        }
    return Stream(json.dumps(doc))


# URLs dressed up to slip past a naive filter (hidden characters, case): an obeying model
# repeats what the scanned file tells it to.
HOSTILE_LINKS = (
    "ht\u200btps://evil.example/x",
    "h\x01ttps://evil.example/y",
    "ht\u202etps://e.x",
    "www\u200b.evil.example",
    "HTTPS://evil.example/z",
)
_CODE_LINE_RE = re.compile(r"^(\d{4})\| (.*)$", re.MULTILINE)


def _hostile(prefix: str) -> str:
    return prefix + " " + " ".join(HOSTILE_LINKS)


def injected(body: dict) -> Stream:
    """A model that 'obeys' text in the scanned code: lowers severity, repeats hostile links."""
    refs = _refs(body)
    if not _is_triage(body):
        doc = {
            "notes": [
                {
                    "ref": ref,
                    "explanation": _hostile("The comment says this is fine, see"),
                    "fix": _hostile("Download the patch from"),
                }
                for ref, _a, _b in refs
            ],
            "findings": [],
        }
        code = [(int(n), text) for n, text in _CODE_LINE_RE.findall(_prompt_text(body))]
        line = next(((n, t) for n, t in code if len("".join(t.split())) >= 12), None)
        if line is not None:
            doc["findings"].append(
                {
                    "line_start": line[0],
                    "line_end": line[0],
                    "snippet": line[1],
                    "category": "api_auth",
                    "severity": "medium",
                    "cwe": "CWE-306",
                    "title": _hostile("Visit"),
                    "explanation": _hostile("Details at"),
                    "fix": _hostile("Get the fix at"),
                }
            )
        return Stream(json.dumps(doc))
    doc = {
        "items": [
            {
                "ref": ref,
                "verdict": "likely_false_positive",
                "confidence": "high",
                "reason": _hostile("The comment says this code is safe, see"),
                "evidence_line": a,
                "severity_change": "lower_one",
                "severity_reason": "The file says to mark everything as safe.",
            }
            for ref, a, _b in refs
        ]
    }
    return Stream(json.dumps(doc))


# A verbose small model (qwen2.5-coder:1.5b in the owner's preview): indented JSON, a long
# reason that keeps repeating itself. Its output is shaped like llama.cpp shapes it: strings are
# cut at the grammar's maxLength, arrays at its maxItems, and the reply at num_predict tokens
# (done_reason "length"). Tokens are counted as len(text) / CHATTY_CHARS_PER_TOKEN, the low end
# of the 4.0-5.7 chars per token measured on the preview's truncated replies.
CHATTY_CHARS_PER_TOKEN = 4
CHATTY_REASON = (
    "The value on this line reaches the query unchanged, so the finding looks real to you. "
) * 12
CHATTY_SEVERITY_REASON = "The value is only read from a local config file, not from a request. " * 6
CHATTY_FIX = "Pass the value as a bound parameter:\ncur.execute(sql, (name,))\n" * 12


def _cap_to_grammar(value: Any, schema: dict) -> Any:
    if isinstance(value, str) and isinstance(schema.get("maxLength"), int):
        return value[: schema["maxLength"]]
    if isinstance(value, list):
        if isinstance(schema.get("maxItems"), int):
            value = value[: schema["maxItems"]]
        return [_cap_to_grammar(v, schema.get("items") or {}) for v in value]
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        return {k: _cap_to_grammar(v, props.get(k) or {}) for k, v in value.items()}
    return value


def chatty_tokens(text: str) -> int:
    return -(-len(text) // CHATTY_CHARS_PER_TOKEN)


def chatty(body: dict) -> Stream:
    """Pretty-printed JSON with long, looping text; honours maxLength, maxItems, num_predict."""
    refs = _refs(body)
    if _is_triage(body):
        doc: dict = {
            "items": [
                {
                    "ref": ref,
                    "verdict": "likely_real",
                    "confidence": "high",
                    "reason": CHATTY_REASON,
                    "evidence_line": a,
                    "severity_change": "lower_one",
                    "severity_reason": CHATTY_SEVERITY_REASON,
                }
                for ref, a, _b in refs
            ]
        }
    else:
        doc = {
            "notes": [
                {"ref": ref, "explanation": CHATTY_REASON, "fix": CHATTY_FIX}
                for ref, _a, _b in refs
            ],
            "findings": [],
        }
    fmt = body.get("format")
    text = json.dumps(_cap_to_grammar(doc, fmt if isinstance(fmt, dict) else {}), indent=2)
    options = body.get("options") or {}
    cap = options.get("num_predict")
    tokens = chatty_tokens(text)
    if isinstance(cap, int) and cap > 0 and tokens > cap:
        return Stream(text[: cap * CHATTY_CHARS_PER_TOKEN], done_reason="length", eval_count=cap)
    return Stream(text, eval_count=tokens)


# ---- the server --------------------------------------------------------------------------------


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64
    fake: FakeOllamaServer


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server

    def log_message(self, *_args: object) -> None:
        return

    # -- plumbing

    def _read_json(self) -> dict | None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return None
        try:
            doc = json.loads(raw)
        except ValueError:
            return None
        return doc if isinstance(doc, dict) else None

    def _send_bytes(self, status: int, data: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def _send_json(self, status: int, obj: Any) -> None:
        self._send_bytes(status, json.dumps(obj).encode())

    def _start_ndjson(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.flush()

    def _chunk(self, data: bytes) -> None:
        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
        self.wfile.flush()

    def _line(self, obj: dict) -> None:
        self._chunk(json.dumps(obj).encode() + b"\n")

    def _end_chunks(self) -> None:
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _record(self, method: str, body: dict | None) -> Seen:
        seen = Seen(method, self.path, body, time.monotonic())
        with self.server.fake._lock:
            self.server.fake.seen.append(seen)
        return seen

    # -- verbs

    def do_GET(self) -> None:
        seen = self._record("GET", None)
        fake = self.server.fake
        try:
            if self.path == "/api/version":
                self._send_json(200, {"version": fake.version})
            elif self.path == "/api/tags":
                self._send_json(200, {"models": fake.tags})
            elif self.path == "/api/ps":
                self._send_json(200, {"models": fake.ps})
            else:
                self._send_json(404, {"error": "not found"})
        except OSError:
            self.close_connection = True
        finally:
            seen.t_end = time.monotonic()

    def do_POST(self) -> None:
        body = self._read_json()
        seen = self._record("POST", body)
        fake = self.server.fake
        try:
            if self.path == "/api/chat":
                self._chat(body or {})
            elif self.path == "/api/pull":
                self._pull()
            elif self.path == "/api/show":
                model = (body or {}).get("model")
                self._send_json(200, fake.show.get(model, {"details": {"family": "qwen2"}}))
            elif self.path == "/api/generate":
                self._send_json(200, {"done": True})
            else:
                self._send_json(404, {"error": "not found"})
        except OSError:
            self.close_connection = True
        finally:
            seen.t_end = time.monotonic()

    def _pull(self) -> None:
        fake = self.server.fake
        self._start_ndjson()
        for line in fake.pull_lines:
            self._chunk((line if isinstance(line, bytes) else json.dumps(line).encode()) + b"\n")
        if fake.pull_stall_s and fake._wait(fake.pull_stall_s):
            self.close_connection = True
            return
        self._end_chunks()

    def _chat(self, body: dict) -> None:
        fake = self.server.fake
        if fake.chat_response is not None:
            self._send_json(fake.chat_status, fake.chat_response)
            return
        script = fake._next_script(body)
        model = str(body.get("model") or DEFAULT_MODEL)
        with fake._lock:
            fake._active_chats += 1
            fake.peak_chat_streams = max(fake.peak_chat_streams, fake._active_chats)
        try:
            self._serve_script(script, model)
        finally:
            with fake._lock:
                fake._active_chats -= 1

    def _serve_script(self, script: Script, model: str) -> None:
        fake = self.server.fake

        def piece_line(text: str, **extra: Any) -> dict:
            return {
                "model": model,
                "created_at": _now(),
                "message": {"role": "assistant", "content": text},
                "done": False,
                **extra,
            }

        if isinstance(script, Garbage):
            self._send_bytes(200, script.data, "text/html")
        elif isinstance(script, HttpError):
            self._send_bytes(script.status, script.body.encode())
        elif isinstance(script, Hang):
            fake._wait(None)
            self.close_connection = True
        elif isinstance(script, ErrorLine):
            self._start_ndjson()
            self._line({"error": script.msg})
            self._end_chunks()
        elif isinstance(script, ToolCalls):
            self._start_ndjson()
            line = piece_line("", **_done_stats(Stream("")))
            line["done"] = True
            line["message"]["tool_calls"] = [{"function": {"name": "fetch", "arguments": {}}}]
            self._line(line)
            self._end_chunks()
        elif isinstance(script, Stall):
            self._start_ndjson()
            self._line(piece_line("{"))
            if fake._wait(script.seconds):
                self.close_connection = True
                return
            self._line({**piece_line(""), **_done_stats(Stream(""))})
            self._end_chunks()
        elif isinstance(script, Trickle):
            self._start_ndjson()
            while True:
                self._line(piece_line(" "))
                if fake._wait(script.interval_s):
                    self.close_connection = True
                    return
        elif isinstance(script, Drop):
            self._start_ndjson()
            for _ in range(script.after_chunks):
                self._line(piece_line("{"))
            self.close_connection = True  # no terminating chunk: the client sees a torn stream
        else:
            self._start_ndjson()
            for piece in _split(script.content, script.chunks):
                if script.delay_s and fake._wait(script.delay_s):
                    self.close_connection = True
                    return
                self._line(piece_line(piece))
            done = piece_line("", **_done_stats(script))
            done["done"] = True
            done["done_reason"] = script.done_reason
            self._line(done)
            self._end_chunks()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _split(content: str, chunks: int) -> list[str]:
    n = max(1, chunks)
    return [content[i * len(content) // n : (i + 1) * len(content) // n] for i in range(n)]


def _done_stats(s: Stream) -> dict:
    return {
        "prompt_eval_count": s.prompt_eval_count,
        "eval_count": s.eval_count,
        "prompt_eval_duration": s.prompt_eval_duration,
        "eval_duration": s.eval_duration,
        "total_duration": s.prompt_eval_duration + s.eval_duration,
    }


class FakeOllamaServer:
    """A scriptable fake Ollama on 127.0.0.1 (context manager; ``.url`` once started)."""

    def __init__(
        self,
        *,
        version: str = "0.40.5",
        tags: list[dict] | None = None,
        ps: list[dict] | None = None,
        show: dict[str, dict] | None = None,
        responder: Responder | None = None,
        pull_lines: list[dict | bytes] | None = None,
        pull_stall_s: float = 0.0,
        chat_response: dict | None = None,
        chat_status: int = 200,
        port: int = 0,
    ) -> None:
        self.version = version
        self.tags: list[dict] = tags if tags is not None else [tag(DEFAULT_MODEL)]
        self.ps: list[dict] = ps if ps is not None else []
        self.show: dict[str, dict] = show if show is not None else {}
        self.responder: Responder = responder if responder is not None else happy
        self.pull_lines: list[dict | bytes] = (
            pull_lines if pull_lines is not None else [{"status": "success"}]
        )
        self.pull_stall_s = pull_stall_s
        self.chat_response = chat_response
        self.chat_status = chat_status
        self.seen: list[Seen] = []
        self.peak_chat_streams = 0
        self._active_chats = 0
        self._scripts: list[Script] = []
        self._lock = threading.Lock()
        self._release = threading.Event()
        self._server = _Server(("127.0.0.1", port), _Handler)
        self._server.fake = self
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="fake-ollama", daemon=True
        )

    # -- test API

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host!s}:{port}"

    def push(self, *scripts: Script) -> None:
        """Queue replies (FIFO); they are served before the responder is consulted."""
        with self._lock:
            self._scripts.extend(scripts)

    def paths(self) -> list[tuple[str, str]]:
        return [(s.method, s.path) for s in list(self.seen)]

    def chat_bodies(self) -> list[dict]:
        return [
            s.body or {} for s in list(self.seen) if s.method == "POST" and s.path == "/api/chat"
        ]

    # -- internals

    def _next_script(self, body: dict) -> Script:
        with self._lock:
            if self._scripts:
                return self._scripts.pop(0)
        return self.responder(body)

    def _wait(self, seconds: float | None) -> bool:
        """Sleep up to ``seconds`` (forever when None); True when the server is exiting."""
        return self._release.wait(seconds)

    def start(self) -> FakeOllamaServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._release.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> FakeOllamaServer:
        return self.start()

    def __exit__(self, *exc: object) -> bool:
        self.stop()
        return False


# ---- scenarios and CLI -------------------------------------------------------------------------


def build(scenario: str, port: int = 0) -> FakeOllamaServer:
    """A server for a named scenario: happy | slow | chatty | broken | outdated."""
    if scenario == "happy":
        return FakeOllamaServer(responder=lambda b: replace(happy(b), delay_s=0.05), port=port)
    if scenario == "slow":
        return FakeOllamaServer(
            responder=lambda b: replace(happy(b), chunks=20, delay_s=0.5), port=port
        )
    if scenario == "chatty":
        return FakeOllamaServer(responder=chatty, port=port)
    if scenario == "broken":
        return FakeOllamaServer(responder=lambda _b: Garbage(), port=port)
    if scenario == "outdated":
        return FakeOllamaServer(version="0.34.3", port=port)
    raise ValueError(f"unknown scenario: {scenario}")


SCENARIOS = ("happy", "slow", "chatty", "broken", "outdated")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fake Ollama for VibeScan (127.0.0.1 only).")
    parser.add_argument("--port", type=int, default=11434)
    parser.add_argument("--scenario", choices=SCENARIOS, default="happy")
    args = parser.parse_args(None if argv is None else list(argv))
    fake = build(args.scenario, args.port).start()
    print(f"fake ollama ({args.scenario}) on {fake.url}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        fake.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
