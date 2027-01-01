"""Find local AI already on this computer: apps, servers that are running, downloaded models.

Everything is read-only. Apps are found by the Windows uninstall list, known folders, the PATH and
running programs; servers by asking their default ports on 127.0.0.1; models by listing the folders
those apps keep them in. There is no whole-disk search: every folder walk is bounded, and nothing
is opened except Ollama's small manifests and LM Studio's folder pointer.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sys
import time
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import psutil

from app.ai import models as ai_models
from app.capabilities import _local_model_name
from app.config import REPO_ROOT

MIN_MODEL_BYTES = 50 * 1024 * 1024  # smaller files are test data, tokenizers or adapters
MAX_ENTRIES = 20_000
MAX_DEPTH = 6
WALK_BUDGET_S = 5.0
PROBE_TIMEOUT_S = 2.0
MAX_REPLY_BYTES = 1024 * 1024
MAX_MODELS = 200

WEIGHTS = (".safetensors", ".bin", ".pt", ".pth", ".onnx")
_PART = re.compile(r"-\d{5}-of-\d{5}$")


@dataclass
class Places:
    """Where to look. Tests point it at a temporary folder."""

    home: Path
    env: dict[str, str]
    platform: str
    data_dir: Path | None = None

    @classmethod
    def here(cls, data_dir: Path | None = None) -> Places:
        return cls(Path.home(), dict(os.environ), sys.platform, data_dir)

    def _env_dir(self, name: str, fallback: Path) -> Path:
        value = self.env.get(name)
        return Path(value) if value else fallback

    @property
    def local(self) -> Path:
        """Per-user data that stays on this machine."""
        if self.platform == "win32":
            return self._env_dir("LOCALAPPDATA", self.home / "AppData" / "Local")
        if self.platform == "darwin":
            return self.home / "Library" / "Application Support"
        return self._env_dir("XDG_DATA_HOME", self.home / ".local" / "share")

    @property
    def roaming(self) -> Path:
        """Where desktop apps built on Electron keep their settings."""
        if self.platform == "win32":
            return self._env_dir("APPDATA", self.home / "AppData" / "Roaming")
        if self.platform == "darwin":
            return self.home / "Library" / "Application Support"
        return self._env_dir("XDG_CONFIG_HOME", self.home / ".config")


# --- where each app keeps its models ------------------------------------------------------------


def _ollama_stores(p: Places) -> list[Path]:
    stores = [p.home / ".ollama" / "models"]
    if value := p.env.get("OLLAMA_MODELS"):
        stores.append(Path(value))
    if p.platform.startswith("linux"):
        stores.append(Path("/usr/share/ollama/.ollama/models"))
    if p.data_dir is not None:
        stores.append(p.data_dir / "models")  # the Ollama that VibeScan's own setup started
    return stores


def _lmstudio_models(p: Places) -> list[Path]:
    found = [p.home / ".lmstudio" / "models", p.home / ".cache" / "lm-studio" / "models"]
    try:
        # LM Studio's home can be moved; this one-line file says where it went.
        with (p.home / ".lmstudio-home-pointer").open(encoding="utf-8") as f:
            pointer = f.read(4096).strip()
    except (OSError, ValueError):
        pointer = ""
    if pointer and "\0" not in pointer and Path(pointer).is_absolute():
        found.append(Path(pointer) / "models")
    return found


def _jan_models(p: Places) -> list[Path]:
    base = (p.roaming if p.platform == "win32" else p.local) / "Jan" / "data"
    return [base / "llamacpp" / "models", base / "mlx" / "models"]


def _gpt4all_models(p: Places) -> list[Path]:
    return [p.local / "nomic.ai" / "GPT4All"]


def _anythingllm_models(p: Places) -> list[Path]:
    return [p.roaming / "anythingllm-desktop" / "storage" / "models"]


def _no_models(p: Places) -> list[Path]:
    return []


@dataclass(frozen=True)
class App:
    id: str
    name: str
    title: re.Pattern[str]  # its name in the Windows list of installed apps
    process: re.Pattern[str]  # its program name, without .exe
    commands: tuple[str, ...] = ()
    folders: tuple[str, ...] = ()  # install folders: {local}, {home}, {repo}
    mac_app: str | None = None
    model_dirs: Callable[[Places], list[Path]] = _no_models


def _re(text: str) -> re.Pattern[str]:
    return re.compile(text, re.IGNORECASE)


APPS: tuple[App, ...] = (
    App(
        "ollama",
        "Ollama",
        _re(r"ollama\b"),
        _re(r"ollama( app)?$"),
        ("ollama",),
        ("{local}/Programs/Ollama", "{repo}/.tools/ollama"),
        "Ollama.app",
    ),
    App(
        "lmstudio",
        "LM Studio",
        _re(r"lm[ -]?studio\b"),
        _re(r"(lm[ -]?studio|lms)$"),
        ("lms",),
        mac_app="LM Studio.app",
        model_dirs=_lmstudio_models,
    ),
    App(
        "jan",
        "Jan",
        _re(r"jan( v?\d[\w.]*)?$"),
        _re(r"jan$"),
        mac_app="Jan.app",
        model_dirs=_jan_models,
    ),
    App(
        "gpt4all",
        "GPT4All",
        _re(r"gpt4all\b"),
        _re(r"gpt4all$"),
        folders=("{home}/gpt4all",),
        mac_app="gpt4all/bin/gpt4all.app",
        model_dirs=_gpt4all_models,
    ),
    App(
        "anythingllm",
        "AnythingLLM",
        _re(r"anything ?llm\b"),
        _re(r"anythingllm(desktop)?$"),
        mac_app="AnythingLLM.app",
        model_dirs=_anythingllm_models,
    ),
    App("msty", "Msty", _re(r"msty\b"), _re(r"msty( ?studio)?$"), mac_app="Msty.app"),
    App(
        "koboldcpp",
        "KoboldCpp",
        _re(r"koboldcpp\b"),
        _re(r"koboldcpp[\w.-]*$"),
        ("koboldcpp",),
    ),
    App(
        "llamacpp",
        "llama.cpp",
        _re(r"llama\.cpp\b"),
        _re(r"llama-server$"),
        ("llama-server", "llama-cli"),
    ),
    App("localai", "LocalAI", _re(r"localai\b"), _re(r"local-?ai$"), ("local-ai",)),
    App("comfyui", "ComfyUI (pictures)", _re(r"comfyui\b"), _re(r"comfyui$"), ("comfy",)),
    App(
        "textgen", "Text Generation WebUI", _re(r"text[- ]generation[- ]webui\b"), _re(r"textgen$")
    ),
)
BY_ID = {app.id: app for app in APPS}


# --- installed apps -----------------------------------------------------------------------------


@dataclass
class Found:
    """One app or server, as seen so far."""

    id: str
    name: str
    installed: bool = False
    running: bool = False
    version: str | None = None
    location: str | None = None
    port: int | None = None
    models: dict[str, int | None] = field(default_factory=dict)  # name: size in bytes
    size: int = 0  # all its model files together
    server: Server | None = None  # where VibeScan can talk to it


def _registry_apps() -> list[tuple[str, str | None, str | None]]:  # pragma: no cover - Windows
    """(name, version, folder) of every installed program."""
    if sys.platform != "win32":
        return []
    import winreg

    key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    roots = (
        (winreg.HKEY_CURRENT_USER, 0),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
    )

    def text(key: Any, name: str) -> str | None:
        try:
            value, _ = winreg.QueryValueEx(key, name)
        except OSError:
            return None
        return value.strip() or None if isinstance(value, str) else None

    rows: list[tuple[str, str | None, str | None]] = []
    for root, view in roots:
        try:
            parent = winreg.OpenKey(root, key_path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with parent:
            for index in range(winreg.QueryInfoKey(parent)[0]):
                try:
                    with winreg.OpenKey(parent, winreg.EnumKey(parent, index)) as key:
                        if name := text(key, "DisplayName"):
                            folder = text(key, "InstallLocation")
                            if not folder and (icon := text(key, "DisplayIcon")):
                                folder = str(Path(icon.rsplit(",", 1)[0].strip('"')).parent)
                            rows.append((name, text(key, "DisplayVersion"), folder))
                except OSError:
                    continue
    return rows


def _processes() -> list[str]:
    names = []
    for proc in psutil.process_iter(["name"]):
        name = proc.info.get("name") or ""
        names.append(name[:-4] if name.lower().endswith(".exe") else name)
    return names


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def find_apps(
    p: Places,
    registry: list[tuple[str, str | None, str | None]],
    processes: list[str],
    which: Callable[[str], str | None] = shutil.which,
) -> dict[str, Found]:
    found: dict[str, Found] = {}
    for app in APPS:
        hit = Found(app.id, app.name)
        for name, version, folder in registry:
            if app.title.match(name):
                hit.installed, hit.version, hit.location = True, version, folder
                break
        if not hit.installed:
            folders = [
                Path(f.format(local=p.local, home=p.home, repo=REPO_ROOT)) for f in app.folders
            ]
            if app.mac_app and p.platform == "darwin":
                folders += [
                    Path("/Applications") / app.mac_app,
                    p.home / "Applications" / app.mac_app,
                ]
            place = next((f for f in folders if _exists(f)), None)
            if place is None:
                command = next((c for c in map(which, app.commands) if c), None)
                place = Path(command).parent if command else None
            if place is not None:
                hit.installed, hit.location = True, str(place)
        if any(app.process.match(name) for name in processes):
            hit.installed = hit.running = True
        if hit.installed:
            found[app.id] = hit
    if "koboldcpp" not in found and (exe := _portable_kobold(p)):
        found["koboldcpp"] = Found("koboldcpp", "KoboldCpp", True, location=str(exe.parent))
    return found


def _portable_kobold(p: Places) -> Path | None:
    """KoboldCpp has no installer: it is one file that people keep where they downloaded it."""
    for folder in (p.home / "Downloads", p.home / "Desktop"):
        try:
            for path in folder.iterdir():
                if re.match(r"koboldcpp[\w.-]*$", path.name, re.IGNORECASE) and path.is_file():
                    return path
        except OSError:
            continue
    return None


# --- models on disk -----------------------------------------------------------------------------


class Walk:
    """Lists files without ever turning into a whole-disk crawl."""

    def __init__(self, budget_s: float = WALK_BUDGET_S, max_entries: int = MAX_ENTRIES) -> None:
        self.deadline = time.monotonic() + budget_s
        self.left = max_entries
        self.stopped = False

    def files(self, root: Path, depth: int = MAX_DEPTH) -> Iterator[tuple[Path, int]]:
        """(path, size) under [root]. Folder links are not followed."""
        stack = [(root, depth)]
        while stack:
            folder, levels = stack.pop()
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if self.left <= 0 or time.monotonic() > self.deadline:
                            self.stopped = True
                            return
                        self.left -= 1
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if levels > 0:
                                    stack.append((Path(entry.path), levels - 1))
                            elif entry.is_file():
                                yield Path(entry.path), entry.stat().st_size
                        except OSError:
                            continue
            except OSError:
                continue


def file_models(walk: Walk, root: Path, depth: int = MAX_DEPTH) -> dict[str, int]:
    """Models kept as files: one per .gguf (its parts joined), one per .safetensors folder."""
    sizes: dict[str, int] = {}
    for path, size in walk.files(root, depth):
        suffix, stem = path.suffix.lower(), path.stem
        if suffix == ".gguf" and not stem.lower().startswith("mmproj"):
            name = _PART.sub("", stem)
        elif suffix == ".safetensors" and path.parent != root:
            name = path.parent.name
        else:
            continue
        sizes[name] = sizes.get(name, 0) + size
    return {name: size for name, size in sizes.items() if size >= MIN_MODEL_BYTES}


def ollama_models(walk: Walk, store: Path) -> dict[str, int]:
    """Names and sizes from Ollama's manifests, so it works while Ollama is closed."""
    root = store / "manifests"
    found: dict[str, int] = {}
    for path, size in walk.files(root):
        parts = path.relative_to(root).parts  # host / namespace / model / tag
        if len(parts) != 4 or size > MAX_REPLY_BYTES:
            continue
        try:
            layers = json.loads(path.read_text("utf-8"))["layers"]
            # A cloud model has no weights here, so it is not a local one.
            if not any(str(layer["mediaType"]).endswith("image.model") for layer in layers):
                continue
            total = sum(int(layer["size"]) for layer in layers)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        host, namespace, model, tag = parts
        name = model if namespace == "library" else f"{namespace}/{model}"
        found[f"{name}:{tag}" if host == "registry.ollama.ai" else f"{host}/{name}:{tag}"] = total
    return found


def hugging_face_models(walk: Walk, p: Places) -> tuple[Path, dict[str, int]]:
    """Models that Python tools and llama.cpp downloaded from Hugging Face."""
    if value := p.env.get("HF_HUB_CACHE"):
        root = Path(value)
    elif value := p.env.get("HF_HOME"):
        root = Path(value) / "hub"
    else:
        root = p.home / ".cache" / "huggingface" / "hub"
    found: dict[str, int] = {}
    try:
        repos = [d for d in root.iterdir() if d.name.startswith("models--")]
    except OSError:
        return root, found
    for repo in repos:
        versions: dict[str, int] = {}
        snapshots = repo / "snapshots"
        for path, size in walk.files(snapshots):
            if path.suffix.lower() in (*WEIGHTS, ".gguf"):
                version = path.relative_to(snapshots).parts[0]
                versions[version] = versions.get(version, 0) + size
        # Versions share files, so the largest one is the honest size.
        if (size := max(versions.values(), default=0)) >= MIN_MODEL_BYTES:
            found[repo.name.removeprefix("models--").replace("--", "/")] = size
    return root, found


# --- running servers ----------------------------------------------------------------------------


@dataclass
class Server:
    app_id: str
    port: int
    version: str | None = None
    models: dict[str, int | None] = field(default_factory=dict)
    needs_key: bool = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


NEEDS_KEY = object()


async def _get(client: httpx.AsyncClient, url: str) -> Any:
    """The JSON behind [url], NEEDS_KEY, or None. Never follows redirects."""
    try:
        async with asyncio.timeout(PROBE_TIMEOUT_S), client.stream("GET", url) as reply:
            if reply.status_code in (401, 403):
                return NEEDS_KEY
            if reply.status_code != 200:
                return None
            raw = b""
            async for chunk in reply.aiter_bytes():
                raw += chunk
                if len(raw) > MAX_REPLY_BYTES:
                    return None
        return json.loads(raw)
    except (httpx.HTTPError, OSError, TimeoutError, ValueError, RecursionError):
        return None


def _rows(doc: Any, key: str) -> list[dict[str, Any]]:
    rows = doc.get(key) if isinstance(doc, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _ids(doc: Any) -> dict[str, int | None]:
    return {r["id"][:200]: None for r in _rows(doc, "data")[:MAX_MODELS] if _named(r, "id")}


def _named(row: dict[str, Any], key: str) -> bool:
    return isinstance(row.get(key), str) and bool(row[key])


def _version(value: Any) -> str | None:
    return value[:40] if isinstance(value, str) and value else None


async def _ask_ollama(client: httpx.AsyncClient, base: str, port: int) -> Server | None:
    version, tags = await asyncio.gather(
        _get(client, f"{base}/api/version"), _get(client, f"{base}/api/tags")
    )
    if not isinstance(version, dict) or not _version(version.get("version")):
        return None
    server = Server("ollama", port, _version(version["version"]))
    for row in _rows(tags, "models")[:MAX_MODELS]:
        if name := _local_model_name(row):
            size = row.get("size")
            server.models[name[:200]] = size if isinstance(size, int) else None
    return server


async def _ask_lmstudio(client: httpx.AsyncClient, base: str, port: int) -> Server | None:
    doc = await _get(client, f"{base}/api/v0/models")
    if doc is NEEDS_KEY:
        return Server("lmstudio", port, needs_key=True)
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        return None
    kinds = {r["id"]: r.get("type") for r in _rows(doc, "data") if _named(r, "id")}
    names = {n: s for n, s in _ids(doc).items() if kinds.get(n) != "embeddings"}
    return Server("lmstudio", port, models=names)


async def _ask_kobold(client: httpx.AsyncClient, base: str, port: int) -> Server | None:
    doc = await _get(client, f"{base}/api/extra/version")
    if not isinstance(doc, dict) or doc.get("result") != "KoboldCpp":
        return None
    listed = await _get(client, f"{base}/v1/models")
    return Server(
        "koboldcpp",
        port,
        _version(doc.get("version")),
        _ids(listed),
        needs_key=listed is NEEDS_KEY,
    )


async def _ask_comfy(client: httpx.AsyncClient, base: str, port: int) -> Server | None:
    doc = await _get(client, f"{base}/system_stats")
    system = doc.get("system") if isinstance(doc, dict) else None
    if not isinstance(system, dict) or "comfyui_version" not in system:
        return None
    return Server("comfyui", port, _version(system["comfyui_version"]))


OWNERS = {"llamacpp": "llamacpp", "localai": "localai"}


def _openai(default: str | None) -> Callable:
    """Servers that speak OpenAI's format. [default]: whose port this is, if only one app's."""

    async def ask(client: httpx.AsyncClient, base: str, port: int) -> Server | None:
        doc = await _get(client, f"{base}/v1/models")
        if doc is NEEDS_KEY and default is not None:
            return Server(default, port, needs_key=True)
        if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
            return None
        owners = {str(r.get("owned_by")).lower() for r in _rows(doc, "data")}
        app_id = next((OWNERS[o] for o in owners if o in OWNERS), default or "server")
        return Server(app_id, port, models=_ids(doc))

    return ask


# Each app's default port.
SERVERS: dict[int, Callable] = {
    1234: _ask_lmstudio,
    1337: _openai("jan"),
    4891: _openai("gpt4all"),
    5000: _openai(None),  # Text Generation WebUI, but also many other programs
    5001: _ask_kobold,
    8080: _openai(None),  # llama.cpp before its port changed, and LocalAI
    8188: _ask_comfy,
    9931: _openai("llamacpp"),
}


async def find_servers(ollama_url: str, skip: Collection[int] = ()) -> list[Server]:
    """Ask the default ports. [skip]: VibeScan's own ports, so a honeypot never sees a 'visitor'."""
    parts = urlsplit(ollama_url)
    asks: dict[int, tuple[str, Callable]] = {
        port: (f"http://127.0.0.1:{port}", ask) for port, ask in SERVERS.items()
    }
    asks[11434] = ("http://127.0.0.1:11434", _ask_ollama)
    asks[parts.port or 80] = (ollama_url.rstrip("/"), _ask_ollama)
    async with httpx.AsyncClient(trust_env=False, timeout=PROBE_TIMEOUT_S) as client:
        replies = await asyncio.gather(
            *(ask(client, base, port) for port, (base, ask) in asks.items() if port not in skip)
        )
    return [r for r in replies if r is not None]


# --- putting it together ------------------------------------------------------------------------


def _on_disk(
    p: Places, found: dict[str, Found], walk: Walk
) -> list[tuple[str, str, Path, dict[str, int]]]:
    """Models on disk as (app id, name, folder, models), including ones whose app is gone."""
    rows = []
    for store in dict.fromkeys(_ollama_stores(p)):
        rows.append(("ollama", "Ollama", store, ollama_models(walk, store)))
    for app in APPS:
        for folder in dict.fromkeys(app.model_dirs(p)):
            rows.append((app.id, app.name, folder, file_models(walk, folder)))
    folder, models = hugging_face_models(walk, p)
    rows.append(("huggingface", "Hugging Face downloads", folder, models))
    if value := p.env.get("LLAMA_CACHE"):
        rows.append(("llamacpp", "llama.cpp", Path(value), file_models(walk, Path(value))))
    downloads = p.home / "Downloads"
    rows.append(("files", "Loose model files", downloads, file_models(walk, downloads, 2)))
    return rows


def _advice(item: Found, active: Server | None) -> tuple[str, str]:
    """(can VibeScan use it: ready, setup or no; one plain sentence)."""
    if item.id == "ollama":
        if active is not None:
            if not ai_models.version_ok(active.version):
                need = ai_models.MIN_OLLAMA_VERSION_TEXT
                return "setup", f"VibeScan needs Ollama {need} or newer. Update Ollama to use it."
            if any(ai_models.can_chat(name) for name in active.models):
                return "ready", "Works with VibeScan. Pick any of its models."
            return "setup", "Works with VibeScan once you download a model."
        if item.running:
            return "setup", "Ollama is open, but not at the address VibeScan uses."
        if not item.installed:
            return "setup", "Models were left on this PC, but Ollama itself was not found."
        if item.models:
            return "setup", "Start Ollama and VibeScan can use it. Its models are already here."
        return "setup", "Start Ollama, then download a model."
    if item.id == "comfyui":
        return "no", "This one makes pictures, so it can't explain code."
    if item.server is not None:
        if item.server.needs_key:
            return "setup", "It asks for an API key. Turn the key off in its server settings."
        if any(ai_models.can_chat(name) for name in item.server.models):
            if item.id not in BY_ID:
                return "ready", (
                    "Works with VibeScan. Only pick it if you know this program: "
                    "VibeScan will send it your code."
                )
            return "ready", "Works with VibeScan. Pick any of its models."
        return "setup", "It is running, but has no model loaded. Load one, then search again."
    if item.id in ("huggingface", "files") or not item.installed:
        return "no", "Model files only. Open them in an app like LM Studio to use them."
    return "setup", HOW_TO_START.get(item.id, "Start its local server, then search again.")


HOW_TO_START = {
    "lmstudio": "Open LM Studio, go to Developer and start the server, then search again.",
    "jan": "In Jan, open Settings, Local API Server, and press Start Server. Then search again.",
    "gpt4all": "In GPT4All, open Settings and turn on Enable Local Server. Then search again.",
    "koboldcpp": "Start KoboldCpp with a model, then search again.",
    "llamacpp": "Start llama-server with a model, then search again.",
    "anythingllm": "It runs models through another app. Start that app, then search again.",
    "msty": "Start its local AI service, then add its address below.",
    "textgen": "Start it with the --api option and load a model, then search again.",
}


def app_name(server: str) -> str:
    """What to call the app behind a server address, judged by its port."""
    names = {1234: "lmstudio", 1337: "jan", 4891: "gpt4all", 5001: "koboldcpp", 9931: "llamacpp"}
    port = urlsplit(server).port
    return BY_ID[names[port]].name if port in names else f"AI server on port {port}"


def _size_of(served: str, files: dict[str, int | None]) -> int | None:
    """The size of the file behind a model the app calls [served] (``org/gemma-3-4b``)."""
    short = re.sub(r"[^a-z0-9]", "", served.rsplit("/", 1)[-1].lower())
    hits = [s for n, s in files.items() if short and short in re.sub(r"[^a-z0-9]", "", n.lower())]
    return hits[0] if len(hits) == 1 else None


def _row(item: Found, active: Server | None) -> dict[str, Any]:
    use, note = _advice(item, active)
    names = sorted(item.models, key=lambda n: (-(item.models[n] or 0), n.lower()))
    return {
        "id": item.id,
        "name": item.name,
        "installed": item.installed,
        "running": item.running,
        "version": item.version,
        "location": item.location,
        "port": item.port,
        "models": [
            {
                "name": n,
                "size_bytes": item.models[n],
                "usable": item.server is not None
                and use == "ready"
                and n in item.server.models
                and ai_models.can_chat(n),
            }
            for n in names[:MAX_MODELS]
        ],
        "model_count": len(names),
        "size_bytes": item.size,
        # The address to save as `ai_server`; null for the Ollama VibeScan already talks to.
        "server": item.server.url if item.server and item.server is not active else None,
        "use": use,
        "note": note,
    }


async def scan(ollama_url: str, places: Places, skip_ports: Collection[int] = ()) -> dict[str, Any]:
    walk = Walk()

    def disk() -> tuple[dict[str, Found], list]:
        apps = find_apps(places, _registry_apps(), _processes())
        return apps, _on_disk(places, apps, walk)

    servers, (found, stores) = await asyncio.gather(
        find_servers(ollama_url, skip_ports), asyncio.to_thread(disk)
    )
    for app_id, name, folder, models in stores:
        if not models:
            continue
        item = found.setdefault(app_id, Found(app_id, name))
        item.location = item.location or str(folder)
        for model, size in models.items():
            item.models.setdefault(model, size)
        item.size = sum(size or 0 for size in item.models.values())

    own_port = urlsplit(ollama_url).port or 80
    active = next((s for s in servers if s.app_id == "ollama" and s.port == own_port), None)
    for server in servers:
        known = BY_ID.get(server.app_id)
        key = server.app_id if known else f"server-{server.port}"
        name = known.name if known else "Another AI server"
        item = found.setdefault(key, Found(key, name))
        item.installed = item.running = True
        if item.server is None or server is active:
            item.server = server
            item.port = server.port
            item.version = server.version or item.version
        if server.app_id == "ollama":
            item.models.update(server.models)
            item.size = sum(size or 0 for size in item.models.values())
        elif server.models:
            # The app's own names are the ones to ask for; they would repeat the files on disk.
            item.models = {name: _size_of(name, item.models) for name in server.models}

    rank = {"ready": 0, "setup": 1, "no": 2}
    items = [_row(item, active) for item in found.values()]
    items.sort(key=lambda r: (rank[r["use"]], not r["running"], not r["installed"], r["name"]))
    return {"items": items, "complete": not walk.stopped}
