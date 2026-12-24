"""The AI plugin: ``hooks.load_plugins()`` imports this module and calls ``register()`` (R8)."""

from app.ai import calibrate, job, runs, serialize
from app.api import serializers
from app.jobs.hooks import register_after_summary, register_job_kind, register_on_startup


def register() -> None:
    """Register the AI hook, job kinds, startup sweep and loaders; idempotent (all named)."""
    register_after_summary("ai", job.queue_ai_after_scan)
    register_job_kind("ai_run", job.run_ai_job)
    register_job_kind("ai_calibrate", calibrate.run_calibrate_job)
    register_on_startup("ai_runs_sweep", runs.sweep_unfinished)
    serializers.set_ai_loaders(findings=serialize.finding_ai_loader, scans=serialize.scan_ai_loader)
