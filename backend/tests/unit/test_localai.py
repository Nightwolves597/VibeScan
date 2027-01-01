"""Finding local AI that is already installed, running or downloaded."""

import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app import localai
from app.localai import Places

MB = 1024 * 1024


def places(tmp_path: Path, platform: str = "win32", **env: str) -> Places:
    return Places(tmp_path, env, platform)


def big(path: Path, size: int = 60 * MB) -> Path:
    """A file that reports [size] without using the disk space."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.truncate(size)
    return path


def manifest(store: Path, name: str, size: int, media: str = "application/vnd.ollama.image.model"):
    path = store / "manifests" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"layers": [{"mediaType": media, "size": size}]}), "utf-8")


@pytest.fixture
def serve():
    """serve({path: json}) starts a server on a free port and returns the port."""
    servers = []

    def start(routes: dict, hits: list | None = None) -> int:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if hits is not None:
                    hits.append(self.path)
                body = routes.get(self.path)
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_port

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def quiet(monkeypatch, tmp_path):
    """No real programs, registry, PATH, servers or system folders: only what a test adds."""
    monkeypatch.setattr(localai, "_registry_apps", lambda: [])
    monkeypatch.setattr(localai, "_processes", lambda: [])
    monkeypatch.setattr(localai.shutil, "which", lambda c: None)
    monkeypatch.setattr(localai.find_apps, "__defaults__", (lambda c: None,))
    monkeypatch.setattr(localai, "REPO_ROOT", tmp_path / "repo")

    async def none(url, skip=()):
        return []

    monkeypatch.setattr(localai, "find_servers", none)


def scan(p: Places) -> dict[str, dict]:
    doc = asyncio.run(localai.scan("http://127.0.0.1:11434", p))
    return {row["id"]: row for row in doc["items"]}


def test_apps_are_found_by_windows_name_program_folder_and_path(tmp_path):
    (tmp_path / "AppData/Local/Programs/Ollama").mkdir(parents=True)
    found = localai.find_apps(
        places(tmp_path),
        [
            ("LM Studio 0.4.20", "0.4.20", r"C:\LM Studio"),
            ("Jan", "0.7.5", None),
            ("January Calendar", "1.0", None),
            ("Microsoft Edge", "140", None),
        ],
        ["koboldcpp_nocuda", "chat", "explorer"],
        {"llama-server": "/tools/llama/llama-server"}.get,
    )
    assert set(found) == {"ollama", "lmstudio", "jan", "koboldcpp", "llamacpp"}
    assert found["lmstudio"].version == "0.4.20"
    assert found["lmstudio"].location == r"C:\LM Studio"
    assert found["jan"].version == "0.7.5"
    assert found["koboldcpp"].running and not found["ollama"].running
    assert Path(found["llamacpp"].location) == Path("/tools/llama")


def test_similar_names_are_not_mistaken_for_ai(tmp_path):
    names = ["January Calendar", "Janitor", "My LM Studio notes", "Mstyle"]
    registry = [(name, None, None) for name in names]
    assert not localai.find_apps(places(tmp_path), registry, ["janitor", "almsx"], lambda c: None)


def test_portable_koboldcpp_in_downloads(tmp_path):
    (tmp_path / "Downloads").mkdir()
    (tmp_path / "Downloads/koboldcpp-nocuda.exe").write_bytes(b"MZ")
    found = localai.find_apps(places(tmp_path), [], [], lambda c: None)
    assert found["koboldcpp"].location == str(tmp_path / "Downloads")


def test_closed_ollama_still_lists_its_models(quiet, tmp_path):
    (tmp_path / "AppData/Local/Programs/Ollama").mkdir(parents=True)
    store = tmp_path / ".ollama/models"
    manifest(store, "registry.ollama.ai/library/qwen2.5-coder/7b", 4_700_000_000)
    manifest(store, "registry.ollama.ai/someone/tuned/latest", 2_000_000_000)
    manifest(store, "registry.ollama.ai/library/big-cloud/cloud", 300, "application/other")
    (store / "manifests/registry.ollama.ai/library/broken").mkdir()
    (store / "manifests/registry.ollama.ai/library/broken/latest").write_text("{nope")
    row = scan(places(tmp_path))["ollama"]
    assert row["models"] == [
        {"name": "qwen2.5-coder:7b", "size_bytes": 4_700_000_000, "usable": False},
        {"name": "someone/tuned:latest", "size_bytes": 2_000_000_000, "usable": False},
    ]
    assert row["installed"] and not row["running"]
    assert row["use"] == "setup" and "already here" in row["note"]


def test_ollama_models_env_folder(quiet, tmp_path):
    store = tmp_path / "elsewhere"
    manifest(store, "registry.ollama.ai/library/llama3/8b", 9_000)
    row = scan(places(tmp_path, OLLAMA_MODELS=str(store)))["ollama"]
    assert row["models"][0]["name"] == "llama3:8b"
    assert not row["installed"] and "was not found" in row["note"]


def test_model_files_of_other_apps(quiet, tmp_path):
    p = places(tmp_path)
    lm = tmp_path / ".lmstudio/models/org/Gemma-GGUF"
    big(lm / "gemma-Q4-00001-of-00002.gguf", 100 * MB)
    big(lm / "gemma-Q4-00002-of-00002.gguf", 70 * MB)
    big(lm / "mmproj-gemma.gguf")
    big(tmp_path / ".lmstudio/models/org/mlx-model/model.safetensors")
    big(tmp_path / "AppData/Roaming/Jan/data/llamacpp/models/janhq/v3/Jan-v3.gguf")
    big(tmp_path / "AppData/Local/nomic.ai/GPT4All/Llama-3.gguf")
    big(tmp_path / "AppData/Roaming/anythingllm-desktop/storage/models/a/b.gguf")
    big(tmp_path / "Downloads/loose.gguf")
    big(tmp_path / "Downloads/tiny.gguf", 5 * MB)
    big(tmp_path / "Downloads/movie.mp4")
    rows = scan(p)
    assert {m["name"]: m["size_bytes"] for m in rows["lmstudio"]["models"]} == {
        "gemma-Q4": 170 * MB,
        "mlx-model": 60 * MB,
    }
    assert rows["jan"]["models"][0]["name"] == "Jan-v3"
    assert rows["gpt4all"]["models"][0]["name"] == "Llama-3"
    assert rows["anythingllm"]["model_count"] == 1
    assert [m["name"] for m in rows["files"]["models"]] == ["loose"]
    assert all(row["use"] == "no" for row in rows.values())


def test_lmstudio_moved_home(quiet, tmp_path):
    (tmp_path / ".lmstudio-home-pointer").write_text(str(tmp_path / "D"), "utf-8")
    big(tmp_path / "D/models/org/repo/phi.gguf")
    assert scan(places(tmp_path))["lmstudio"]["models"][0]["name"] == "phi"


def test_hugging_face_counts_shared_files_once(quiet, tmp_path):
    repo = tmp_path / ".cache/huggingface/hub/models--org--name"
    big(repo / "blobs/abc")
    for version in ("v1", "v2"):
        (repo / "snapshots" / version).mkdir(parents=True)
        os.symlink(repo / "blobs/abc", repo / "snapshots" / version / "model.safetensors")
    big(tmp_path / ".cache/huggingface/hub/datasets--org--data/snapshots/v1/x.bin")
    row = scan(places(tmp_path))["huggingface"]
    assert row["models"] == [{"name": "org/name", "size_bytes": 60 * MB, "usable": False}]


def test_nothing_installed(quiet, tmp_path):
    assert scan(places(tmp_path)) == {}


def test_walk_stops_at_its_limit(tmp_path):
    folder = tmp_path / "files"  # other fixtures put folders in tmp_path, which count as entries
    folder.mkdir()
    for i in range(20):
        (folder / f"{i}.txt").touch()
    walk = localai.Walk(max_entries=5)
    assert len(list(walk.files(folder))) == 5
    assert walk.stopped


def test_running_servers_are_recognised(monkeypatch, serve):
    ollama = serve(
        {
            "/api/version": {"version": "0.40.4"},
            "/api/tags": {"models": [{"name": "llama3:8b", "size": 5}, {"name": "x:cloud"}]},
        }
    )
    lm = serve(
        {
            "/api/v0/models": {
                "data": [{"id": "gemma", "type": "llm"}, {"id": "x", "type": "embeddings"}]
            }
        }
    )
    llama = serve({"/v1/models": {"data": [{"id": "phi.gguf", "owned_by": "llamacpp"}]}})
    other = serve({"/v1/models": {"object": "list", "data": [{"id": "mystery"}, 7, {"id": 1}]}})
    kobold = serve({"/api/extra/version": {"result": "KoboldCpp", "version": "1.99"}})
    comfy = serve({"/system_stats": {"system": {"comfyui_version": "0.9.1"}}})
    website = serve({"/v1/models": b"<html>my app</html>"})
    monkeypatch.setattr(
        localai,
        "SERVERS",
        {
            lm: localai._ask_lmstudio,
            llama: localai._openai(None),
            other: localai._openai(None),
            kobold: localai._ask_kobold,
            comfy: localai._ask_comfy,
            website: localai._openai(None),
        },
    )
    rows = asyncio.run(localai.find_servers(f"http://127.0.0.1:{ollama}", skip={11434}))
    by_port = {row.port: row for row in rows}
    assert by_port[ollama].version == "0.40.4"
    assert by_port[ollama].models == {"llama3:8b": 5}
    assert by_port[lm].app_id == "lmstudio" and by_port[lm].models == {"gemma": None}
    assert by_port[llama].app_id == "llamacpp"
    assert by_port[other].app_id == "server" and by_port[other].models == {"mystery": None}
    assert by_port[kobold].version == "1.99"
    assert by_port[comfy].app_id == "comfyui"
    assert website not in by_port


def test_own_ports_are_never_contacted(monkeypatch, serve):
    hits: list[str] = []
    port = serve({"/v1/models": {"data": []}}, hits)
    monkeypatch.setattr(localai, "SERVERS", {port: localai._openai(None)})
    asyncio.run(localai.find_servers("http://127.0.0.1:11434", skip={port, 11434}))
    assert hits == []


@pytest.mark.parametrize(
    ("version", "models", "use"),
    [
        ("0.40.4", {"qwen2.5-coder:7b": 1}, "ready"),
        ("0.40.4", {"llama3:8b": 1}, "ready"),
        ("0.40.4", {"nomic-embed-text": 1}, "setup"),
        ("0.1.0", {"qwen2.5-coder:7b": 1}, "setup"),
    ],
)
def test_running_ollama_says_if_vibescan_can_use_it(
    quiet, monkeypatch, tmp_path, version, models, use
):
    async def one(url, skip=()):
        return [localai.Server("ollama", 11434, version, models)]

    monkeypatch.setattr(localai, "find_servers", one)
    row = scan(places(tmp_path))["ollama"]
    assert (row["use"], row["running"], row["port"]) == (use, True, 11434)


def test_unknown_server_gets_its_own_row(quiet, monkeypatch, tmp_path):
    async def one(url, skip=()):
        return [localai.Server("server", 5000, models={"mystery": None})]

    monkeypatch.setattr(localai, "find_servers", one)
    row = scan(places(tmp_path))["server-5000"]
    assert row["name"] == "Another AI server" and row["use"] == "ready"
    assert row["server"] == "http://127.0.0.1:5000" and "will send it your code" in row["note"]


def test_running_app_offers_its_own_model_names(quiet, monkeypatch, tmp_path):
    big(tmp_path / ".lmstudio/models/org/Gemma-3-4B-GGUF/gemma-3-4b-it-Q4_K_M.gguf", 70 * MB)

    async def one(url, skip=()):
        return [
            localai.Server("lmstudio", 1234, models={"google/gemma-3-4b": None, "bge-m3": None})
        ]

    monkeypatch.setattr(localai, "find_servers", one)
    row = scan(places(tmp_path))["lmstudio"]
    assert (row["use"], row["server"]) == ("ready", "http://127.0.0.1:1234")
    assert row["size_bytes"] == 70 * MB
    assert row["models"] == [
        {"name": "google/gemma-3-4b", "size_bytes": 70 * MB, "usable": True},
        {"name": "bge-m3", "size_bytes": None, "usable": False},
    ]


def test_running_app_with_a_key_or_no_model_says_what_to_do(quiet, monkeypatch, tmp_path):
    async def two(url, skip=()):
        return [localai.Server("jan", 1337, needs_key=True), localai.Server("llamacpp", 9931)]

    monkeypatch.setattr(localai, "find_servers", two)
    rows = scan(places(tmp_path))
    assert rows["jan"]["use"] == "setup" and "API key" in rows["jan"]["note"]
    assert rows["llamacpp"]["use"] == "setup" and "no model loaded" in rows["llamacpp"]["note"]
