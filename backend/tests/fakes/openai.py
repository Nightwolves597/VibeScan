"""A fake local AI app that speaks OpenAI's format, as strict or sloppy as real ones are.

``style``: ``lmstudio`` takes everything and streams; ``no_schema`` refuses JSON schemas and answers
with thinking, prose and a code fence; ``gpt4all`` refuses streaming and every option it does not
know, and sends the answer whole. Binds 127.0.0.1 only.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tests.fakes.ollama import happy

GPT4ALL_KNOWS = {"model", "messages", "max_tokens", "temperature", "top_p", "min_p"}


def answer(body: dict) -> str:
    """What a good model replies, from the same script as the fake Ollama."""
    text = "\n".join(m["content"] for m in body["messages"])
    key = "items" if "TASK: triage" in text else "notes"
    return happy({**body, "format": {"required": [key]}}).content


class FakeOpenAi:
    def __init__(self, style: str = "lmstudio", models: tuple[str, ...] = ("any-model",)) -> None:
        self.style = style
        self.models = list(models)
        self.chats: list[dict] = []  # every chat request, refused ones included
        self.reply: Any = answer
        self.error: tuple[int, str] | None = None
        self.finish = "stop"
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def send(self, status: int, data: bytes, kind: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def json(self, status: int, doc: Any) -> None:
                self.send(status, json.dumps(doc).encode())

            def do_GET(self) -> None:
                if fake.style == "needs_key":
                    self.json(401, {"error": "missing key"})
                elif self.path == "/v1/models":
                    self.json(200, {"data": [{"id": m} for m in fake.models]})
                else:
                    self.json(404, {"error": "no such page"})

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.chats.append(body)
                if fake.error is not None:
                    return self.json(fake.error[0], {"error": {"message": fake.error[1]}})
                if fake.style == "no_schema" and "response_format" in body:
                    return self.json(400, {"error": "response_format is not supported"})
                if fake.style == "gpt4all" and (extra := set(body) - GPT4ALL_KNOWS):
                    return self.json(400, {"error": f"Unrecognized request argument: {extra}"})
                text = fake.reply(body)
                if fake.style == "no_schema":
                    text = f"<think>Hmm, {{maybe}}?</think>Sure! Here it is:\n```json\n{text}\n```"
                if not body.get("stream"):
                    message = {"role": "assistant", "content": text}
                    return self.json(
                        200,
                        {
                            "choices": [{"message": message, "finish_reason": fake.finish}],
                            "usage": {"prompt_tokens": 400, "completion_tokens": 90},
                        },
                    )
                lines = [{"choices": [{"delta": {"role": "assistant", "content": ""}}]}]
                lines += [
                    {"choices": [{"delta": {"content": text[i : i + 40]}}]}
                    for i in range(0, len(text), 40)
                ]
                lines.append({"choices": [{"delta": {}, "finish_reason": fake.finish}]})
                lines.append({"choices": [], "usage": {"prompt_tokens": 400}})
                data = "".join(f"data: {json.dumps(line)}\n\n" for line in lines)
                self.send(200, (data + "data: [DONE]\n\n").encode(), "text/event-stream")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> FakeOpenAi:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
