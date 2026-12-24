"""Registers the `network` scan kind and its scan-owning `network_scan` job (R59, R62, R78).

Loaded through `hooks.PLUGIN_MODULES`; `register()` is idempotent (re-registering replaces the
kind in place).
"""

from app.jobs import kinds
from app.network import gate, job, summary


def register() -> None:
    kinds.register_scan_kind(
        "network",
        validate_payload=gate.validate_payload,
        start_job=job.run_network_scan,
        result_shape=summary.result_shape,
        public_target=summary.public_target,
    )
