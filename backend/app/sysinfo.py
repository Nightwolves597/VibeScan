"""This computer's hardware, read once per request, and which local AI model suits it.

Everything here is read from the OS (psutil, the Windows registry, `nvidia-smi`, `sysctl`), never
from the network. `recommend` is pure so the rules are unit-tested without real hardware.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import psutil

GIB = 1024**3
PROBE_TIMEOUT_S = 6.0
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

# The two models VibeScan's prompts are tuned for (app.capabilities.ALLOWED_MODELS).
MODEL_7B = "qwen2.5-coder:7b"
MODEL_SMALL = "qwen2.5-coder:1.5b"

# Download size and the memory each needs to run with VibeScan's 8k context (q4 weights + KV).
MODEL_FACTS: dict[str, dict[str, Any]] = {
    MODEL_SMALL: {
        "label": "Qwen2.5 Coder 1.5B",
        "download_gb": 1.0,
        "needs_gb": 1.6,
        "quality": "Good for short explanations. Fast on almost any PC.",
    },
    MODEL_7B: {
        "label": "Qwen2.5 Coder 7B",
        "download_gb": 4.7,
        "needs_gb": 5.5,
        "quality": "Much better explanations and fix suggestions. Needs a decent GPU or lots of "
        "RAM.",
    },
}

# Generic sizes, so people see what else their PC could run in Ollama (4-bit weights).
GENERIC_SIZES: tuple[tuple[str, float], ...] = (
    ("1.5B", 1.2),
    ("3B", 2.2),
    ("7B", 4.9),
    ("14B", 9.3),
    ("32B", 20.0),
    ("70B", 42.0),
)

GPU_HEADROOM_GB = 0.8  # context cache and driver overhead on top of the weights
CPU_HEADROOM_GB = 4.0  # Windows, the browser and VibeScan itself
MIN_GPU_FOR_7B_GB = 6.0
MIN_RAM_FOR_7B_CPU_GB = 15.0


@dataclass
class Gpu:
    name: str
    vram_gb: float | None  # None when the OS does not report it reliably
    vendor: str  # "nvidia" | "amd" | "intel" | "apple" | "other"
    usable_for_ai: bool  # Ollama can run models on it (NVIDIA CUDA, Apple Metal, AMD ROCm)


@dataclass
class Specs:
    os: str
    cpu: str
    cores_physical: int
    cores_logical: int
    cpu_ghz: float | None
    ram_total_gb: float
    ram_free_gb: float
    disk_free_gb: float | None
    gpus: list[Gpu] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


# --- probes -------------------------------------------------------------------------------------


def _run(cmd: list[str]) -> str:
    try:
        done = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_S,
            creationflags=_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def _cpu_name() -> str:
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            )
            value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            if isinstance(value, str) and value.strip():
                return " ".join(value.split())
        except OSError:
            pass
    elif sys.platform == "darwin":
        out = _run(["sysctl", "-n", "machdep.cpu.brand_string"]).strip()
        if out:
            return out
    else:
        try:
            for line in Path("/proc/cpuinfo").read_text("utf-8", "replace").splitlines():
                if line.lower().startswith("model name"):
                    return " ".join(line.split(":", 1)[1].split())
        except OSError:
            pass
    return platform.processor() or platform.machine() or "Unknown CPU"


def _os_name() -> str:
    if sys.platform == "win32":
        release, version = platform.release(), platform.version()
        build = version.split(".")[-1] if version else ""
        # Windows 11 still reports release "10"; build 22000+ is 11.
        if release == "10" and build.isdigit() and int(build) >= 22000:
            release = "11"
        return f"Windows {release} (build {build})" if build else f"Windows {release}"
    if sys.platform == "darwin":
        return f"macOS {platform.mac_ver()[0]}"
    return f"{platform.system()} {platform.release()}"


def _vendor(name: str) -> str:
    n = name.lower()
    if "nvidia" in n or "geforce" in n or "rtx" in n or "quadro" in n:
        return "nvidia"
    if "amd" in n or "radeon" in n:
        return "amd"
    if "intel" in n or "arc" in n:
        return "intel"
    if "apple" in n:
        return "apple"
    return "other"


def parse_nvidia_smi(text: str) -> list[Gpu]:
    gpus = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2 or not parts[0]:
            continue
        try:
            vram = round(float(parts[1]) / 1024, 1)
        except ValueError:
            vram = None
        gpus.append(Gpu(name=parts[0], vram_gb=vram, vendor="nvidia", usable_for_ai=True))
    return gpus


def _nvidia() -> list[Gpu]:
    exe = shutil.which("nvidia-smi")
    if exe is None and sys.platform == "win32":
        cand = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "nvidia-smi.exe"
        exe = str(cand) if cand.exists() else None
    if exe is None:
        return []
    return parse_nvidia_smi(
        _run([exe, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"])
    )


def _windows_gpus() -> list[Gpu]:
    ps = (
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    out = _run(
        [
            str(ps),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }",
        ]
    )
    names = [" ".join(line.split()) for line in out.splitlines() if line.strip()]
    skip = re.compile(r"(?i)basic display|remote display|virtual|parsec|meta virtual")
    gpus = []
    for name in names:
        if skip.search(name):
            continue
        vendor = _vendor(name)
        # Win32_VideoController.AdapterRAM caps at 4 GB, so VRAM stays unknown here.
        gpus.append(Gpu(name=name, vram_gb=None, vendor=vendor, usable_for_ai=vendor == "nvidia"))
    return gpus


def _mac_gpu(ram_gb: float) -> list[Gpu]:
    if platform.machine() == "arm64":
        # Apple silicon shares memory; Ollama can use about 2/3 of it for the GPU.
        return [
            Gpu(
                name="Apple silicon GPU",
                vram_gb=round(ram_gb * 0.66, 1),
                vendor="apple",
                usable_for_ai=True,
            )
        ]
    return []


def read_gpus(ram_gb: float) -> list[Gpu]:
    nvidia = _nvidia()
    others: list[Gpu] = []
    if sys.platform == "win32":
        others = [g for g in _windows_gpus() if g.vendor != "nvidia" or not nvidia]
    elif sys.platform == "darwin":
        others = _mac_gpu(ram_gb)
    return nvidia + others


def read_specs(data_dir: Path | None = None) -> Specs:
    vm = psutil.virtual_memory()
    ram_total = round(vm.total / GIB, 1)
    freq = None
    try:
        f = psutil.cpu_freq()
        if f and f.max:
            freq = round(f.max / 1000, 2)
        elif f and f.current:
            freq = round(f.current / 1000, 2)
    except (OSError, NotImplementedError, RuntimeError):
        freq = None
    disk = None
    try:
        target = data_dir if data_dir and data_dir.exists() else Path.home()
        disk = round(psutil.disk_usage(str(target)).free / GIB, 1)
    except OSError:
        disk = None
    return Specs(
        os=_os_name(),
        cpu=_cpu_name(),
        cores_physical=psutil.cpu_count(logical=False) or 1,
        cores_logical=psutil.cpu_count(logical=True) or 1,
        cpu_ghz=freq,
        ram_total_gb=ram_total,
        ram_free_gb=round(vm.available / GIB, 1),
        disk_free_gb=disk,
        gpus=read_gpus(ram_total),
    )


# --- recommendation (pure) ----------------------------------------------------------------------


def best_gpu(specs: Specs) -> Gpu | None:
    usable = [g for g in specs.gpus if g.usable_for_ai and g.vram_gb]
    return max(usable, key=lambda g: g.vram_gb or 0) if usable else None


def _generic_verdicts(specs: Specs, gpu: Gpu | None) -> list[dict[str, Any]]:
    rows = []
    vram = gpu.vram_gb if gpu else 0.0
    for size, need in GENERIC_SIZES:
        if vram and vram >= need + GPU_HEADROOM_GB:
            verdict, level = "Runs fast on your GPU", "great"
        elif specs.ram_total_gb >= need + CPU_HEADROOM_GB:
            verdict, level = ("Runs on your CPU (slow)" if need > 4 else "Runs on your CPU"), "ok"
        elif vram and specs.ram_total_gb + vram >= need + CPU_HEADROOM_GB:
            verdict, level = "Squeezes in (GPU + RAM, slow)", "slow"
        else:
            verdict, level = "Too big for this PC", "no"
        rows.append({"size": size, "needs_gb": need, "verdict": verdict, "level": level})
    return rows


def recommend(
    specs: Specs,
    *,
    installed: list[str] | None = None,
    active_model: str | None = None,
    force_cpu: bool = True,
    ollama_version: str | None = None,
) -> dict[str, Any]:
    """Which of VibeScan's models to use, and whether to run it on the GPU."""
    installed = installed or []
    gpu = best_gpu(specs)
    vram = gpu.vram_gb if gpu else 0.0

    if gpu and vram >= MIN_GPU_FOR_7B_GB:
        pick, run_on = MODEL_7B, "gpu"
        why = (
            f"Your {gpu.name} has {vram:g} GB of video memory, enough to run the 7B model "
            "fully on the GPU. That gives the best explanations at good speed."
        )
    elif specs.ram_total_gb >= MIN_RAM_FOR_7B_CPU_GB:
        pick, run_on = MODEL_7B, "cpu"
        why = (
            f"You have {specs.ram_total_gb:g} GB of RAM, enough for the 7B model on the CPU. "
            "Explanations are better than the small model's but take longer."
        )
    else:
        pick = MODEL_SMALL
        run_on = "gpu" if gpu and vram >= 2.5 else "cpu"
        why = (
            f"With {specs.ram_total_gb:g} GB of RAM"
            + (f" and {vram:g} GB of video memory" if vram else "")
            + ", the 1.5B model is the one that runs smoothly. The 7B model would be very slow "
            "or not fit."
        )

    models = []
    for tag, facts in MODEL_FACTS.items():
        gpu_fits = bool(vram and vram >= facts["needs_gb"] + GPU_HEADROOM_GB)
        cpu_fits = specs.ram_total_gb >= facts["needs_gb"] + CPU_HEADROOM_GB
        if gpu_fits:
            fit = "Runs fast on your GPU"
        elif cpu_fits:
            fit = "Runs on your CPU" + (" (slower)" if tag == MODEL_7B else "")
        else:
            fit = "Too big for this PC"
        models.append(
            {
                "tag": tag,
                **facts,
                "fits": gpu_fits or cpu_fits,
                "fit": fit,
                "installed": tag in installed,
                "active": tag == active_model,
                "recommended": tag == pick,
            }
        )

    actions = []
    if pick not in installed:
        actions.append(
            {"kind": "pull", "model": pick, "label": f"Download {MODEL_FACTS[pick]['label']}"}
        )
    if active_model != pick:
        actions.append({"kind": "use", "model": pick, "label": f"Use {MODEL_FACTS[pick]['label']}"})
    if run_on == "gpu" and force_cpu:
        actions.append({"kind": "gpu_on", "label": "Turn on the GPU for AI"})

    return {
        "model": pick,
        "label": MODEL_FACTS[pick]["label"],
        "run_on": run_on,
        "reason": why,
        "ready": pick in installed and active_model == pick and not (run_on == "gpu" and force_cpu),
        "actions": actions,
        "models": models,
        "generic": _generic_verdicts(specs, gpu),
        "ollama_version": ollama_version,
        "gpu": asdict(gpu) if gpu else None,
    }
