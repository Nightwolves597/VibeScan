"""DKIM selectors the live phase tries (spec §6.3 step 3, product spec §12).

Pure data plus one ordering helper: the selectors a user asked for, then those a pasted header
block names, then those of the sending providers harvesting hinted at, then (only when the zone
is not a wildcard) the common list.
"""

from collections.abc import Sequence

COMMON_SELECTORS: tuple[str, ...] = (
    "selector1",
    "selector2",
    "google",
    "s1",
    "s2",
    "smtpapi",
    "k1",
    "k2",
    "k3",
    "mandrill",
    "zoho",
    "mg",
    "mailgun",
    "pic",
    "krs",
    "smtp",
    "default",
    "dkim",
    "mail",
    "resend",
)

PROVIDER_SELECTORS: dict[str, tuple[str, ...]] = {
    "sendgrid": ("s1", "s2", "smtpapi"),
    "mailgun": ("smtp", "mg", "mailgun", "k1", "pic"),
    "google": ("google",),
    "microsoft": ("selector1", "selector2"),
    "ses": (),
    "postmark": (),
    "resend": ("resend",),
    "zoho": ("zoho", "zmail"),
    "mandrill": ("mandrill",),
}


def selector_order(
    requested: Sequence[str],
    header: Sequence[str],
    providers: Sequence[str],
    *,
    guess: bool,
) -> list[str]:
    """Requested, header and provider selectors, then the common list when `guess`; each once.

    Selectors are compared and returned lower-case (DNS names are case-insensitive); an unknown
    provider name adds nothing.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(selector: str) -> None:
        name = selector.strip().lower()
        if name and name not in seen:
            seen.add(name)
            out.append(name)

    for selector in (*requested, *header):
        add(selector)
    for provider in providers:
        for selector in PROVIDER_SELECTORS.get(provider, ()):
            add(selector)
    if guess:
        for selector in COMMON_SELECTORS:
            add(selector)
    return out
