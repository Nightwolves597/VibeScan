"""The fake web pages and bait files. Every credential in here is made up."""

from __future__ import annotations

from html import escape

_STYLE = (
    "body{background:#f0f0f1;font:14px sans-serif;color:#3c434a}"
    "form{background:#fff;border:1px solid #c3c4c7;margin:8% auto 0;padding:26px;width:270px}"
    "h1{font-size:20px;margin:0 0 16px}input{box-sizing:border-box;display:block;font-size:16px;"
    "margin:4px 0 16px;padding:6px;width:100%}button{background:#2271b1;border:0;color:#fff;"
    "padding:8px 14px}p{color:#b32d2e}"
)

# page style -> (title, login path, user field, password field)
LOGINS = {
    "blog": ("Log In", "/wp-login.php", "log", "pwd"),
    "database": ("Database Admin", "/phpmyadmin/index.php", "pma_username", "pma_password"),
    "panel": ("Admin Panel", "/admin", "username", "password"),
}
# Other addresses that show the login page too.
ALIASES = {
    "blog": ("/", "/wp-admin", "/wp-admin/", "/wp-login.php"),
    "database": ("/", "/phpmyadmin", "/phpmyadmin/", "/pma/", "/phpmyadmin/index.php"),
    "panel": ("/", "/admin", "/admin/", "/login", "/administrator/"),
}

BAIT = {
    "/.env": (
        "APP_ENV=production\nDB_HOST=10.0.0.12\nDB_USER=app\nDB_PASSWORD=winter-Harbor-88\n"
        "ADMIN_EMAIL=admin@example.com\n"
    ),
    "/.git/config": (
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
        '[remote "origin"]\n\turl = https://git.example.com/web/site.git\n'
    ),
    "/backup.sql": (
        "-- Dump of database site\nCREATE TABLE users (id int, email text, password text);\n"
        "INSERT INTO users VALUES (1,'admin@example.com','not-a-real-hash');\n"
    ),
}


def login_page(style: str, failed: bool) -> str:
    title, action, user, password = LOGINS[style]
    error = "<p>Error: the username or password is incorrect.</p>" if failed else ""
    return (
        f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{escape(title)}</title>"
        f'<meta name=robots content="noindex"><style>{_STYLE}</style></head><body>'
        f'<form method=post action="{action}"><h1>{escape(title)}</h1>{error}'
        f"<label>Username<input name={user} autocomplete=off></label>"
        f"<label>Password<input name={password} type=password autocomplete=off></label>"
        "<button>Log In</button></form></body></html>"
    )


def respond(path: str, options: dict[str, str], failed: bool) -> tuple[str, str, str, str]:
    """(status, content type, body, extra header lines) for one request."""
    style = options["page"]
    if failed or path in ALIASES[style]:
        return "200 OK", "text/html; charset=utf-8", login_page(style, failed), ""
    if options["bait_files"] == "yes" and path in BAIT:
        return "200 OK", "text/plain; charset=utf-8", BAIT[path], ""
    return "404 Not Found", "text/html; charset=utf-8", "<h1>Not Found</h1>", ""
