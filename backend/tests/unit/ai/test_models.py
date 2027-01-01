import pytest

from app.ai import models
from app.ai.client import OllamaClient
from app.ai.models import GIB, MODEL_7B, MODEL_SMALL
from tests.fakes.ollama import FakeOllamaServer, tag
from tests.script_helpers import closed_port, load_script

pull_model = load_script("pull_model")


@pytest.mark.parametrize("total", [0, 8 * GIB, 15 * GIB - 1, 15 * GIB, 32 * GIB])
def test_tier_agrees_with_the_setup_script(total):
    assert models.choose_tier(total) == pull_model.choose_tier(total)


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("0.34.3", False),
        ("0.40.3", False),
        ("0.40.4", True),
        ("0.40.10", True),
        ("0.41.0-rc1", True),
        ("1.0.0", True),
        ("", False),
        ("dev", False),
        (None, False),
    ],
)
def test_version_gate(text, ok):
    assert models.version_ok(text) is ok


@pytest.mark.parametrize(
    ("stored", "installed", "ram", "expected"),
    [
        (MODEL_SMALL, {MODEL_7B, MODEL_SMALL}, 32 * GIB, MODEL_SMALL),
        (None, {MODEL_7B, MODEL_SMALL}, 32 * GIB, MODEL_7B),
        (None, {MODEL_SMALL}, 32 * GIB, MODEL_SMALL),
        ("llama3:8b", {MODEL_7B}, 8 * GIB, MODEL_7B),
        (MODEL_7B, {MODEL_SMALL}, 8 * GIB, MODEL_SMALL),
        (None, set(), 32 * GIB, None),
    ],
)
def test_resolve_model_matrix(stored, installed, ram, expected):
    assert models.resolve_model(stored, installed, ram) == expected


def test_installed_models_drop_cloud_remote_and_embedding_tags():
    tags = [
        tag(MODEL_SMALL),
        tag(MODEL_7B, remote_model="qwen-cloud"),
        tag("qwen2.5-coder:7b-cloud"),
        {"name": "llama3:8b"},
        {"name": "nomic-embed-text"},
        {"name": "minilm", "details": {"family": "bert"}},
        "junk",
    ]
    assert list(models.installed_models(tags)) == [MODEL_SMALL, "llama3:8b"]


def test_without_vibescans_own_models_the_best_that_fits_is_used():
    def pick(*sizes, ram=16):
        installed = {name: {"size": int(gb * GIB)} for name, gb in sizes}
        return models.resolve_model(None, installed, ram * GIB)

    assert pick(("llama3:8b", 5), ("phi:3b", 2), ("big:70b", 40)) == "llama3:8b"
    assert pick(("llama3:8b", 5), ("starcoder:3b", 2)) == "starcoder:3b"
    assert pick(("big:70b", 40), ("bigger:120b", 70)) == "big:70b"
    assert models.resolve_model("phi:3b", {"phi:3b": {}, MODEL_7B: {}}, 32 * GIB) == "phi:3b"


def test_ram_gate_uses_the_file_size_of_other_models():
    assert models.ram_ok("x", loaded=[], available=GIB, size=None)
    assert not models.ram_ok("x", loaded=[], available=5 * GIB, size=5 * GIB)
    assert models.ram_ok("x", loaded=[], available=8 * GIB, size=5 * GIB)


def test_ram_gate_matrix():
    need = int(1.6 * GIB) + GIB
    assert models.ram_ok(MODEL_SMALL, loaded=[], available=need) is True
    assert models.ram_ok(MODEL_SMALL, loaded=[], available=need - 1) is False
    assert models.ram_ok(MODEL_SMALL, loaded=[MODEL_SMALL], available=0) is True
    assert models.ram_ok(MODEL_7B, loaded=[MODEL_SMALL], available=6 * GIB) is False


@pytest.mark.parametrize(("cores", "threads"), [(1, 1), (2, 1), (4, 3), (8, 7)])
def test_num_thread_leaves_one_core(cores, threads):
    assert models.num_thread(cores) == threads


def test_remote_detection():
    assert models.is_remote({"remote_host": "https://ollama.com"}) is True
    assert models.is_remote({"details": {"remote_model": "x"}}) is True
    assert models.is_remote({"details": {"family": "qwen2"}}) is False


async def _ready(fake, stored=None):
    client = OllamaClient(fake.url)
    try:
        return await models.check_ready(client, stored, total_bytes=8 * GIB)
    finally:
        await client.aclose()


async def test_check_ready_gate_order():
    with FakeOllamaServer(version="0.34.3") as fake:
        r = await _ready(fake)
        assert (r.ready, r.reason, r.version, r.version_ok) == (
            False,
            "ollama_outdated",
            "0.34.3",
            False,
        )
        fake.version, fake.tags = "0.40.5", []
        assert (await _ready(fake)).reason == "model_missing"
        fake.tags = [tag(MODEL_SMALL)]
        fake.show = {MODEL_SMALL: {"remote_host": "https://ollama.com"}}
        assert (await _ready(fake)).reason == "model_not_allowed"
        fake.show = {}
        r = await _ready(fake)
    assert (r.ready, r.reason, r.model, r.digest) == (
        True,
        None,
        MODEL_SMALL,
        tag(MODEL_SMALL)["digest"],
    )
    assert ("POST", "/api/chat") not in fake.paths()


async def test_unreachable_and_health_fields():
    url = f"http://127.0.0.1:{closed_port()}"
    assert (await models.quick_check(url, None)).reason == "ollama_unreachable"
    with FakeOllamaServer() as fake:
        probe = {"reachable": True, "version": "0.40.5", "models": [MODEL_SMALL]}
        assert await models.health_fields(fake.url, None, probe) == {
            "models": [MODEL_SMALL],
            "version_ok": True,
            "ai_ready": True,
            "ai_reason": None,
        }
    assert await models.health_fields(
        url, None, {"reachable": False, "version": None, "models": []}
    ) == {
        "models": [],
        "version_ok": False,
        "ai_ready": False,
        "ai_reason": "ollama_unreachable",
    }
