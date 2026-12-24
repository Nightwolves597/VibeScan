"""Ownership wording and the shared attestation body (contract "Attestation", R54, R89).

Each non-code scan kind asks the user to confirm ownership with a versioned statement. The
body a client posts is checked here; the stored row is built by the kind's planner.
"""

from dataclasses import dataclass

from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr, ValidationError

from app.errors import ApiError


@dataclass(frozen=True)
class AttestationText:
    kind: str
    text_version: str
    explanation: str | None  # shown above the checkbox
    statement: str  # the checkbox label
    public_text: str | None  # network: second dialog, placeholders {host} and {ip}


ATTESTATION_TEXTS: dict[str, AttestationText] = {
    "network": AttestationText(
        kind="network",
        text_version="net-v1",
        explanation=(
            "VibeScan will connect from this computer to the device you name, try about 60 "
            "common ports, read what the services say about themselves, load a few well-known "
            "pages and check its encryption. It never logs in, never sends attacks and never "
            "floods the device. Checking computers you do not own or are not allowed to test "
            "can be illegal, even when nothing breaks."
        ),
        statement="I own this device, or I have written permission from its owner to test it.",
        public_text=(
            "{host} is on the public internet ({ip}). Your internet provider, the server's "
            "hosting company and security software along the way can see this check. Continue "
            "only if this server is yours."
        ),
    ),
    "email": AttestationText(
        kind="email",
        text_version="email-v1",
        explanation=None,
        statement="I own these domains or I am authorised to check them.",
        public_text=None,
    ),
}

REQUIRED_MESSAGE = "Confirm that you own what you are checking"
REQUIRED_HINT = "Tick the box to confirm you own it or may check it"
OUTDATED_MESSAGE = "The ownership statement changed since this page loaded"
OUTDATED_HINT = "Reload the page"


class AttestationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owned: StrictBool
    text_version: StrictStr = Field(min_length=1, max_length=32)
    retyped: StrictStr | None = Field(default=None, max_length=255)
    confirmed_public: StrictBool = False


def check_attestation(kind: str, raw: object) -> AttestationIn:
    """Parse the `attestation` member of a scan request for `kind`.

    Missing, not an object or not ticked -> 422 attestation_required; any other malformed
    field -> RequestValidationError (located under body.attestation); a wording version
    other than the current one -> 409 attestation_outdated. An unknown kind is a
    programming error (ValueError).
    """
    text = ATTESTATION_TEXTS.get(kind)
    if text is None:
        raise ValueError(f"no attestation wording for kind {kind!r}")
    if not isinstance(raw, dict) or raw.get("owned") is not True:
        raise ApiError(422, "attestation_required", REQUIRED_MESSAGE, REQUIRED_HINT)
    try:
        parsed = AttestationIn.model_validate(raw)
    except ValidationError as exc:
        raise RequestValidationError(
            [{**e, "loc": ("body", "attestation", *e["loc"])} for e in exc.errors()]
        ) from None
    if parsed.text_version != text.text_version:
        raise ApiError(409, "attestation_outdated", OUTDATED_MESSAGE, OUTDATED_HINT)
    return parsed
