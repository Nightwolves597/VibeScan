"""The honeypot types and the options each one offers. The UI builds its form from this."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MAX_TEXT_OPTION = 120


@dataclass(frozen=True)
class Option:
    id: str
    label: str
    default: str
    choices: tuple[tuple[str, str], ...] = ()  # (value, label); empty means free text
    help: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "default": self.default,
            "help": self.help,
            "choices": [{"value": v, "label": label} for v, label in self.choices],
        }


@dataclass(frozen=True)
class HoneypotType:
    id: str
    label: str
    summary: str
    default_port: int
    options: tuple[Option, ...] = field(default=())

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "summary": self.summary,
            "default_port": self.default_port,
            "options": [o.to_json() for o in self.options],
        }


SSH_BANNERS = {
    "ubuntu": "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
    "debian": "OpenSSH_9.2p1 Debian-2+deb12u3",
    "old": "OpenSSH_7.4",
}

TYPES: tuple[HoneypotType, ...] = (
    HoneypotType(
        "ssh",
        "SSH login (brute force)",
        "A fake SSH server. Records every username and password bots try.",
        2222,
        (
            Option(
                "banner",
                "Pretend to be",
                "ubuntu",
                (
                    ("ubuntu", "Ubuntu 24.04 server"),
                    ("debian", "Debian 12 server"),
                    ("old", "Old, outdated server"),
                ),
            ),
            Option(
                "let_in",
                "Let attackers in?",
                "never",
                (
                    ("never", "Never, refuse every password"),
                    ("3", "After 3 tries, into a fake shell"),
                    ("10", "After 10 tries, into a fake shell"),
                ),
                "The fake shell only prints made-up answers. Nothing they type is ever run.",
            ),
        ),
    ),
    HoneypotType(
        "web",
        "Fake admin login page",
        "A web page that looks like an admin login. Records logins and the pages bots look for.",
        8088,
        (
            Option(
                "page",
                "Looks like",
                "blog",
                (
                    ("blog", "Blog admin (/wp-login.php)"),
                    ("database", "Database admin (/phpmyadmin/)"),
                    ("panel", "Plain admin panel (/admin)"),
                ),
            ),
            Option(
                "bait_files",
                "Fake leaked files",
                "yes",
                (("yes", "Yes, serve a fake .env and backup"), ("no", "No, only the login page")),
                "The files hold made-up passwords that work nowhere.",
            ),
        ),
    ),
    HoneypotType(
        "ftp",
        "FTP login",
        "A fake file server. Records every username and password.",
        2121,
    ),
    HoneypotType(
        "telnet",
        "Telnet login (router / camera)",
        "Looks like a cheap router or camera, which is what botnets hunt for.",
        2323,
        (
            Option(
                "device",
                "Pretend to be",
                "router",
                (("router", "Home router"), ("camera", "IP camera"), ("linux", "Linux box")),
            ),
        ),
    ),
    HoneypotType(
        "mysql",
        "MySQL database login",
        "A fake database. Records usernames (MySQL never sends the password itself).",
        3307,
    ),
    HoneypotType(
        "redis",
        "Redis database",
        "A fake Redis that asks for a password. Records passwords and commands.",
        6380,
    ),
    HoneypotType(
        "custom",
        "Any port",
        "Listens on a port you pick and records whatever gets sent to it.",
        9999,
        (Option("greeting", "Text to greet visitors with", "", (), "Leave empty to stay silent."),),
    ),
)

BY_ID = {t.id: t for t in TYPES}


def clean_options(type_id: str, given: dict[str, str]) -> dict[str, str]:
    """Known options only, each a listed choice (or short text); ValueError names a bad one."""
    out: dict[str, str] = {}
    known = {o.id: o for o in BY_ID[type_id].options}
    for key in given:
        if key not in known:
            raise ValueError(f"Unknown option: {key}")
    for option in known.values():
        value = given.get(option.id, option.default)
        if option.choices and value not in {v for v, _ in option.choices}:
            raise ValueError(f"Pick one of the listed values for “{option.label}”.")
        if not option.choices and len(value) > MAX_TEXT_OPTION:
            raise ValueError(f"“{option.label}” can be at most {MAX_TEXT_OPTION} characters.")
        out[option.id] = value
    return out
