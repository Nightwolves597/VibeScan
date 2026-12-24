"""Registers the `email` scan kind and the sending-domain harvest (Plan decision 1, R59/R74).

Loaded by `hooks.load_plugins()` through `PLUGIN_MODULES` (R78). Registration is idempotent:
both registries replace an entry of the same name in place.
"""

from app.email import harvest, job, kind
from app.jobs import hooks, kinds


def register() -> None:
    """The `email` kind (and with it the scan-owning job kind `email_scan`) and the
    `email_domains` post-inventory step."""
    kinds.register_scan_kind(
        "email",
        validate_payload=kind.validate_payload,
        start_job=job.run_email_scan,
        result_shape=kind.result_shape,
        public_target=kind.public_target,
    )
    hooks.register_post_inventory("email_domains", harvest.harvest_step, keys=("email_domains",))
