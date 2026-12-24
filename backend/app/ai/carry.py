"""R41 adapter: which new finding matches which finding of the previous scan.

M2 exports ``match_previous`` from ``app.findings.carry_forward``. M4 never edits that module and
must work with or without it, so the function is looked up at call time; without it, an exact
fingerprint match (opaque string, unique per scan) is used.
"""

from collections.abc import Sequence

from app.db.models import Finding
from app.findings import carry_forward


def previous_match_map(
    previous_rows: Sequence[Finding], new_rows: Sequence[Finding]
) -> dict[int, int]:
    """New finding id -> id of the matching finding in the previous scan."""
    matcher = getattr(carry_forward, "match_previous", None)
    if matcher is not None:
        return matcher(previous_rows, new_rows)
    by_fingerprint = {row.fingerprint: row.id for row in previous_rows}
    return {
        row.id: by_fingerprint[row.fingerprint]
        for row in new_rows
        if row.fingerprint in by_fingerprint
    }
