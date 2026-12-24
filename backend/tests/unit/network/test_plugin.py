from app.jobs import hooks, kinds
from app.network import gate, job, plugin, summary


def test_register_adds_the_network_kind_once():
    plugin.register()
    plugin.register()
    spec = kinds.scan_kind("network")
    assert spec is not None and spec.job_kind == "network_scan"
    assert hooks.owns_scan("network_scan")
    assert hooks.job_kind("network_scan") is job.run_network_scan
    assert spec.validate_payload is gate.validate_payload
    assert spec.result_shape is summary.result_shape
    assert spec.public_target is summary.public_target
    assert kinds.scan_kinds().count("network") == 1
    assert hooks.job_kinds().count("network_scan") == 1
