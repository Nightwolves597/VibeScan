from app.ai import plugin
from app.jobs import hooks


def test_importing_ai_registers_nothing_and_register_is_idempotent():
    import app.ai.job  # noqa: F401

    assert hooks.registered() == [] and hooks.job_kinds() == ["scan"]
    plugin.register()
    plugin.register()
    assert hooks.registered() == ["ai"] and hooks.job_kinds() == ["scan", "ai_run", "ai_calibrate"]
