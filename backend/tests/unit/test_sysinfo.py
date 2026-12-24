"""System specs and the model recommendation."""

from app import sysinfo
from app.sysinfo import MODEL_7B, MODEL_SMALL, Gpu, Specs


def specs(ram: float, gpus=()) -> Specs:
    return Specs(
        os="Windows 11",
        cpu="Test CPU",
        cores_physical=8,
        cores_logical=16,
        cpu_ghz=3.2,
        ram_total_gb=ram,
        ram_free_gb=ram / 2,
        disk_free_gb=100.0,
        gpus=list(gpus),
    )


RTX = Gpu(
    name="NVIDIA GeForce RTX 4060 Laptop GPU", vram_gb=8.0, vendor="nvidia", usable_for_ai=True
)


def test_nvidia_gpu_with_8gb_gets_7b_on_gpu_and_offers_to_turn_the_gpu_on():
    rec = sysinfo.recommend(
        specs(13.7, [RTX]), installed=[MODEL_SMALL], active_model=MODEL_SMALL, force_cpu=True
    )
    assert rec["model"] == MODEL_7B
    assert rec["run_on"] == "gpu"
    kinds = [a["kind"] for a in rec["actions"]]
    assert kinds == ["pull", "use", "gpu_on"]
    assert rec["ready"] is False


def test_lots_of_ram_without_gpu_gets_7b_on_cpu():
    rec = sysinfo.recommend(
        specs(32.0), installed=[MODEL_7B], active_model=MODEL_7B, force_cpu=True
    )
    assert (rec["model"], rec["run_on"], rec["ready"]) == (MODEL_7B, "cpu", True)
    assert rec["actions"] == []


def test_small_pc_gets_the_small_model():
    rec = sysinfo.recommend(specs(8.0), installed=[], active_model=None)
    assert rec["model"] == MODEL_SMALL
    assert rec["run_on"] == "cpu"
    small = next(m for m in rec["models"] if m["tag"] == MODEL_SMALL)
    assert small["recommended"] and small["fits"]


def test_ready_when_recommended_setup_is_in_place():
    rec = sysinfo.recommend(
        specs(16.0, [RTX]), installed=[MODEL_7B], active_model=MODEL_7B, force_cpu=False
    )
    assert rec["ready"] is True
    assert rec["actions"] == []


def test_intel_gpu_without_vram_info_is_ignored_for_ai():
    intel = Gpu(name="Intel(R) UHD Graphics", vram_gb=None, vendor="intel", usable_for_ai=False)
    assert sysinfo.best_gpu(specs(16.0, [intel])) is None


def test_generic_table_marks_big_models_too_big_on_small_pcs():
    rec = sysinfo.recommend(specs(8.0))
    levels = {row["size"]: row["level"] for row in rec["generic"]}
    assert levels["1.5B"] == "ok"
    assert levels["70B"] == "no"


def test_generic_table_uses_the_gpu():
    rec = sysinfo.recommend(specs(16.0, [RTX]))
    levels = {row["size"]: row["level"] for row in rec["generic"]}
    assert levels["7B"] == "great"
    assert levels["14B"] in ("ok", "slow")


def test_parse_nvidia_smi():
    gpus = sysinfo.parse_nvidia_smi("NVIDIA GeForce RTX 4070, 8188\nbad line\n")
    assert len(gpus) == 1
    assert gpus[0].vram_gb == 8.0 and gpus[0].vendor == "nvidia" and gpus[0].usable_for_ai


def test_read_specs_runs_on_this_machine(monkeypatch):
    monkeypatch.setattr(sysinfo, "read_gpus", lambda ram: [])
    s = sysinfo.read_specs()
    assert s.ram_total_gb > 0 and s.cores_logical >= 1 and s.cpu
