"""Sending-domain harvesting from code and config, without lookups (spec §7)."""

import json
import time
from pathlib import Path

import pytest

from app.email import harvest as harvest_mod
from app.email.harvest import (
    HARVEST_FILE_HEAD,
    HARVEST_MAX_BYTES,
    PROVIDER_HINTS,
    harvest,
    harvest_step,
)
from app.intake.inventory import build_inventory
from app.jobs.cancel import ScanCancelled
from app.jobs.hooks import PostInventoryContext

MAIL_VIBE = Path(__file__).parents[2] / "fixtures" / "projects" / "mail-vibe"


class FakeEvents:
    def __init__(self):
        self.logs = []

    def log(self, phase, message, *, level="info", pct=None):
        self.logs.append((phase, message, level))


@pytest.fixture
def root(tmp_path):
    """An empty project tree (the autouse data-dir fixture writes under tmp_path itself)."""
    path = tmp_path / "proj"
    path.mkdir()
    return path


def inv(root):
    return build_inventory(root)


def domains(root):
    return [d["domain"] for d in harvest(root, inv(root), check=lambda: None)]


def test_the_fixture_gives_the_expected_domains():
    got = harvest(MAIL_VIBE, inv(MAIL_VIBE), check=lambda: None)
    assert got == json.loads((MAIL_VIBE / "EXPECTED.json").read_text("utf-8"))
    flat = json.dumps(got)
    assert "@" not in flat and "noreply" not in flat and "gmail.com" not in flat
    assert "internal.corp" not in flat


def test_caps_on_files_and_bytes(root):
    for i in range(2001):
        (root / f"f{i:04}.env").write_text("MAIL_FROM=a@same.dev\n", "utf-8")
    assert harvest(root, inv(root), check=lambda: None)[0]["count"] == 2000
    many = root / "many"
    many.mkdir()
    for i in range(11):
        (many / f"f{i}.env").write_text(f"MAIL_FROM=a@d{i:02}.dev\n", "utf-8")
    assert domains(many) == [f"d{i:02}.dev" for i in range(10)]
    # The inventory skips files over 1 MiB (`too_large`), so the byte budget is filled by 16
    # files whose first HARVEST_FILE_HEAD bytes are read: 16 x 256 KiB = 4 MiB.
    assert HARVEST_MAX_BYTES // HARVEST_FILE_HEAD == 16
    big = root / "big"
    big.mkdir()
    pad = "X=" + "y" * (300 * 1024) + "\n"
    for i in range(16):
        (big / f"a{i:02}.env").write_text(pad, "utf-8")
    (big / "b.env").write_text("MAIL_FROM=a@late.dev\n", "utf-8")
    assert harvest(big, inv(big), check=lambda: None) == []
    (big / "a15.env").unlink()
    assert domains(big) == ["late.dev"]


def test_a_pathological_line_is_linear(root):
    (root / "app.js").write_text("// mail\nconst x = '" + "a@" * 500_000 + "';\n", "utf-8")
    t = time.monotonic()
    harvest(root, inv(root), check=lambda: None)
    assert time.monotonic() - t < 1.0


def test_many_anchors_on_one_line_stay_fast(root):
    line = 'from: "' + "a" * 60 + "@" + "b" * 60 + "." * 3
    (root / "app.js").write_text("// mail\nconst x = '" + line * 4000 + "';\n", "utf-8")
    t = time.monotonic()
    harvest(root, inv(root), check=lambda: None)
    assert time.monotonic() - t < 1.0


def test_cancel_propagates(root):
    (root / ".env").write_text("MAIL_FROM=a@shop.dev\n", "utf-8")

    def stop():
        raise ScanCancelled()

    with pytest.raises(ScanCancelled):
        harvest(root, inv(root), check=stop)


def test_the_soft_deadline_returns_what_was_found(root):
    for i in range(3):
        (root / f"f{i}.env").write_text(f"MAIL_FROM=a@d{i}.dev\n", "utf-8")
    ticks = iter([0.0, 0.1, 2.6, 2.7, 2.8, 2.9])
    got = harvest(root, inv(root), check=lambda: None, clock=lambda: next(ticks, 9.0))
    assert [d["domain"] for d in got] == ["d0.dev"]


def test_the_step_logs_one_event_and_returns_its_key(root):
    (root / ".env").write_text("MAIL_FROM=a@shop.dev\n", "utf-8")
    events = FakeEvents()
    out = harvest_step(PostInventoryContext("s1", root, inv(root), lambda: None, events))
    assert out == {
        "email_domains": [
            {
                "domain": "shop.dev",
                "registrable": "shop.dev",
                "confidence": "high",
                "evidence": [{"file": ".env", "line": 1, "kind": "key", "key": "MAIL_FROM"}],
                "count": 1,
                "providers": [],
            }
        ]
    }
    assert events.logs == [
        ("inventory", "Found 1 possible sending domain (nothing was looked up)", "info")
    ]


def test_the_step_pluralises_and_stays_quiet_when_nothing_is_found(root):
    (root / ".env").write_text("MAIL_FROM=a@shop.dev\nEMAIL_FROM=b@mail.shop.dev\n", "utf-8")
    events = FakeEvents()
    out = harvest_step(PostInventoryContext("s1", root, inv(root), lambda: None, events))
    assert [d["domain"] for d in out["email_domains"]] == ["mail.shop.dev", "shop.dev"]
    assert events.logs == [
        ("inventory", "Found 2 possible sending domains (nothing was looked up)", "info")
    ]
    empty = root / "empty"
    empty.mkdir()
    events = FakeEvents()
    out = harvest_step(PostInventoryContext("s1", empty, inv(empty), lambda: None, events))
    assert out == {"email_domains": []} and events.logs == []


@pytest.mark.parametrize(
    "path",
    [
        "vendor/app.env",
        "src/Tests/app.env",
        "docs/.env",
        "examples/app.env",
        "build/config.json",
        "README.md",
        "yarn.lock",
        "LICENSE.txt",
        "public/app.min.js",
        "notes.txt",
    ],
)
def test_excluded_and_out_of_scope_paths_are_not_read(root, path):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('MAIL_FROM="a@shop.dev"\n// mail\nfrom: "b@shop.dev"\n', "utf-8")
    assert domains(root) == []


def test_source_lines_need_a_mail_context(root):
    (root / "app.py").write_text(
        'x = 1\nsender = "a@far.dev"\n'
        + "y = 2\n" * 4
        + '# smtp\ny = 3\ny = 4\nsender = "b@near.dev"\n',
        "utf-8",
    )
    assert domains(root) == ["near.dev"]


def test_config_and_dotenv_need_no_mail_context(root):
    (root / "config").mkdir()
    (root / "config" / "app.ts").write_text('export default { from: "a@cfg.dev" };\n', "utf-8")
    (root / "app.yaml").write_text("mailgun_domain: mg.yaml.dev\n", "utf-8")
    got = harvest(root, inv(root), check=lambda: None)
    assert [(d["domain"], d["confidence"], d["evidence"][0]["kind"]) for d in got] == [
        ("mg.yaml.dev", "high", "domain_key"),
        ("cfg.dev", "medium", "sender"),
    ]
    assert got[0]["evidence"][0]["key"] == "mailgun_domain"
    assert got[0]["providers"] == ["mailgun"]


@pytest.mark.parametrize(
    "line",
    [
        "MAIL_FROM=a@googlemail.com",
        "MAIL_FROM=a@eu.mail.yahoo.com",
        "MAIL_FROM=a@bounce.sendgrid.net",
        "MAIL_FROM=a@my-app.vercel.app",
        "MAIL_FROM=a@mail.yourdomain.com",
        "MAIL_FROM=a@xxx-shop.dev",
        "MAIL_FROM=a@changeme.dev",
        "MAIL_FROM=${PREFIX}noreply@shop.dev",
        "MAIL_FROM=%s@shop.dev",
        "MAIL_FROM=a@shop.example",
        "MAIL_FROM=a@printer.lan",
        "MAILGUN_DOMAIN={domain}.shop.dev",
    ],
)
def test_false_positive_controls(root, line):
    (root / ".env").write_text(line + "\n", "utf-8")
    assert domains(root) == []


def test_header_literal_and_package_author_object(root):
    (root / "send.php").write_text(
        '<?php\n$h = "To: x\\r\\nFrom: Shop <orders@hdr.dev>\\r\\n"; mail($to, $s, $b, $h);\n',
        "utf-8",
    )
    (root / "package.json").write_text(
        '{\n  "author": {\n    "name": "Ann",\n    "email": "ann@pkg.dev"\n  },\n'
        '  "bugs": {\n    "url": "x",\n    "x": 1,\n    "y": 2,\n    "email": "b@far.dev"\n  }\n}\n',
        "utf-8",
    )
    got = harvest(root, inv(root), check=lambda: None)
    assert [(d["domain"], d["confidence"], d["evidence"]) for d in got] == [
        ("hdr.dev", "medium", [{"file": "send.php", "line": 2, "kind": "header", "key": None}]),
        ("pkg.dev", "low", [{"file": "package.json", "line": 4, "kind": "package", "key": None}]),
    ]


def test_evidence_is_capped_sorted_and_one_row_per_line(root):
    (root / "b.env").write_text("MAIL_FROM=a@shop.dev MAIL_SENDER=b@shop.dev\n", "utf-8")
    (root / "a.js").write_text('// mail\nx({ from: "c@shop.dev" });\n', "utf-8")
    (root / "c.env").write_text("SMTP_USER=d@shop.dev\n", "utf-8")
    (root / "d.env").write_text("SUPPORT_EMAIL=e@shop.dev\n", "utf-8")
    (got,) = harvest(root, inv(root), check=lambda: None)
    assert got["count"] == 4
    assert [(e["file"], e["kind"], e["key"]) for e in got["evidence"]] == [
        ("b.env", "key", "MAIL_FROM"),
        ("c.env", "key", "SMTP_USER"),
        ("d.env", "key", "SUPPORT_EMAIL"),
    ]


def test_provider_hints_name_the_selector_providers():
    names = [name for _rx, name in PROVIDER_HINTS]
    assert names == [
        "sendgrid",
        "mailgun",
        "google",
        "microsoft",
        "ses",
        "postmark",
        "resend",
        "zoho",
        "mandrill",
    ]


@pytest.mark.parametrize(
    "text,provider",
    [
        ("EMAIL_HOST=smtp.sendgrid.net", "sendgrid"),
        ("import sgMail from '@sendgrid/mail';", "sendgrid"),
        ("SMTP_HOST=smtp.gmail.com", "google"),
        ("MAIL_HOST=smtp.office365.com", "microsoft"),
        ("SMTP_HOST=email-smtp.eu-west-1.amazonaws.com", "ses"),
        ("import { SESClient } from '@aws-sdk/client-ses';", "ses"),
        ("client = boto3.client('ses')", "ses"),
        ("SMTP_HOST=smtp.postmarkapp.com", "postmark"),
        ("import { Resend } from 'resend';", "resend"),
        ("SMTP_HOST=smtp.zoho.eu", "zoho"),
        ("MAIL_HOST=smtp.mandrillapp.com", "mandrill"),
    ],
)
def test_provider_hints(root, text, provider):
    (root / "a.js").write_text(text + "\n", "utf-8")
    (root / ".env").write_text("MAIL_FROM=a@shop.dev\n", "utf-8")
    (got,) = harvest(root, inv(root), check=lambda: None)
    assert got["providers"] == [provider]


def test_the_module_opens_no_socket_and_does_no_lookup():
    source = Path(harvest_mod.__file__).read_text("utf-8")
    for banned in ("socket", "getaddrinfo", "dns.", "netpolicy.egress", "urllib", "http"):
        assert banned not in source
