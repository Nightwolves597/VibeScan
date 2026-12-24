"""The one name rule shared with the frontend lane: forbidden control and bidi characters.

Lengths everywhere are len(str), i.e. Unicode code points.
"""

import re

FORBIDDEN_CONTROLS = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)


def has_forbidden_controls(text: str) -> bool:
    return FORBIDDEN_CONTROLS.search(text) is not None
