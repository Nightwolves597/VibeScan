"""Ready-to-paste code that puts honeypot traps on your own website or server.

The templates keep their optional parts between `#if name` and `#endif` lines.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

TEMPLATES = Path(__file__).parent / "templates"

HIDDEN_FIELD = """<!-- Put this inside your <form>. People never see it; bots fill it in. -->
<div style="position:absolute;left:-9999px" aria-hidden="true">
  <label>Leave this empty
    <input type="text" name="website_url" tabindex="-1" autocomplete="off">
  </label>
</div>
"""

NEXT_PROXY = """import { honeypot } from "./honeypot";

// Next.js 15 or older: name this file middleware.ts and the function middleware.
export function proxy(request: Parameters<typeof honeypot>[0]) {
  return honeypot(request);
}

export const config = { matcher: ["/((?!_next/).*)"] };
"""


def render(name: str, on: set[str]) -> str:
    """The template with only the parts named in [on]; `#else` flips the current part."""
    out: list[str] = []
    keep = True
    for line in (TEMPLATES / name).read_text("utf-8").splitlines():
        if line.startswith("#if "):
            keep = line[4:].strip() in on
        elif line == "#else":
            keep = not keep
        elif line == "#endif":
            keep = True
        elif keep:
            out.append(line)
    return "\n".join(out).strip("\n") + "\n"


def _file(name: str, where: str, code: str) -> dict[str, str]:
    return {"name": name, "where": where, "code": code}


def _python(framework: str, on: set[str]) -> str:
    core = render("python_core.py.txt", on)
    if "block" not in on:
        core = core.replace("import ipaddress\n", "")
    return core + "\n\n" + render(f"{framework}.py.txt", on)


def _usage(target: str, form: bool) -> tuple[str, str, str]:
    """(file name, where it goes, code) of the lines to add to the existing app."""
    names = "protect, caught" if form else "protect"
    if target == "express":
        code = (
            f'const {{ {names} }} = require("./honeypot");\n\n'
            "protect(app); // right after `const app = express()`, before your own routes\n"
        )
        if form:
            code += (
                "\n// In the route that receives your form:\n"
                'app.post("/contact", express.urlencoded({ extended: false }), (req, res) => {\n'
                '  if (caught(req)) return res.send("Thanks!"); // a bot: pretend it worked\n'
                "  // ... your normal code\n});\n"
            )
        return "app.js", "Add to your main server file", code
    if target == "flask":
        code = (
            f"from honeypot import {names}\n\nprotect(app)  # right after app = Flask(__name__)\n"
        )
        if form:
            code += (
                "\n\n# In the route that receives your form:\n"
                '@app.post("/contact")\ndef contact():\n    if caught():\n'
                '        return "Thanks!"  # a bot: pretend it worked\n'
                "    ...  # your normal code\n"
            )
        return "app.py", "Add to your main app file", code
    if target == "fastapi":
        code = "from fastapi import Form, Request\n" if form else ""
        code += f"from honeypot import {names}\n\nprotect(app)  # right after app = FastAPI()\n"
        if form:
            code += (
                "\n\n# In the route that receives your form:\n"
                '@app.post("/contact")\n'
                'async def contact(request: Request, website_url: str = Form("")):\n'
                "    if caught(request, website_url):\n"
                '        return {"ok": True}  # a bot: pretend it worked\n'
                "    ...  # your normal code\n"
            )
        return "main.py", "Add to your main app file", code
    if target == "django":
        code = (
            "# settings.py: make it the first entry. Change `mysite` to your project's folder.\n"
            'MIDDLEWARE = [\n    "mysite.honeypot.honeypot",\n'
            "    # ... the ones you already have\n]\n"
        )
        if form:
            code += (
                "\n# In the view that receives your form (from mysite.honeypot import caught):\n"
                "def contact(request):\n    if caught(request):\n"
                '        return HttpResponse("Thanks!")  # a bot: pretend it worked\n'
                "    ...  # your normal code\n"
            )
        return "settings.py", "Add to your settings", code
    if target == "php":
        code = "<?php\nrequire_once __DIR__ . '/honeypot.php'; // first line of every page\n"
        if form:
            code += (
                "\n// In the page that receives your form:\n"
                "if (honeypot_caught()) {\n    exit('Thanks!'); // a bot: pretend it worked\n}\n"
            )
        return "index.php", "Add to the top of your pages", code
    code = (
        'import { caught } from "@/honeypot";\n\n'
        "export async function POST(request: Request) {\n"
        "  const form = await request.formData();\n"
        "  if (caught(request, form)) return Response.json({ ok: true }); // a bot\n"
        "  // ... your normal code\n}\n"
    )
    return "app/contact/route.ts", "In the route that receives your form", code


def build(
    target: str, traps: set[str], response: str, visitor: str, ssh_port: int
) -> dict[str, Any]:
    """Files to add and what to know about them. [visitor]: how the site sees visitor addresses."""
    if target == "ssh":
        return _ssh(response, ssh_port)
    on = {*traps, f"ip_{visitor}", response}
    main = {
        "express": ("honeypot.js", "New file next to your main server file"),
        "nextjs": ("honeypot.ts", "New file in your project root (or in src/ if you have one)"),
        "flask": ("honeypot.py", "New file next to your main app file"),
        "fastapi": ("honeypot.py", "New file next to your main app file"),
        "django": ("honeypot.py", "New file next to settings.py"),
        "php": ("honeypot.php", "New file in your public folder"),
    }[target]
    if target == "express":
        code = render("express.js.txt", on)
    elif target == "nextjs":
        code = render("nextjs.ts.txt", on)
    elif target == "php":
        code = render("php.php.txt", on)
    else:
        code = _python(target, on)
    form = "form" in traps
    files = [_file(*main, code)]
    if target == "nextjs":
        files.append(_file("proxy.ts", "New file next to honeypot.ts", NEXT_PROXY))
    if target == "php" and traps & {"login", "files"}:
        names = (["administrator/?", "admin-login/?"] if "login" in traps else []) + (
            [r"\.env", r"\.git/config", r"backup\.sql"] if "files" in traps else []
        )
        rule = f"RewriteEngine On\nRewriteRule ^({'|'.join(names)})$ honeypot.php [L]\n"
        files.append(_file(".htaccess", "Add to .htaccess in your public folder (Apache)", rule))
    if target != "nextjs" or form:
        files.append(_file(*_usage(target, form)))
    if form:
        files.append(
            _file("your form (HTML)", "Inside every form you want to protect", HIDDEN_FIELD)
        )
    notes = []
    if "login" in traps:
        notes.append(
            "Remove a fake login address from the list if your site really uses it. "
            "/wp-login.php is the real login on WordPress sites."
            if target != "php"
            else "Remove a fake login address from the list if your site really uses it."
        )
    if response == "block":
        notes.append("An address is blocked for one hour after 3 hits, and only until a restart.")
        if target == "php":
            notes[-1] = "An address is blocked for one hour after 3 hits."
        if visitor == "direct" and target != "nextjs":
            notes.append(
                "You chose “visitors connect directly”. If the site is really behind Cloudflare or "
                "another proxy, change that first, or everyone could be blocked together."
            )
    if target == "nextjs":
        notes.append('Hits show up in your server or hosting logs, starting with {"honeypot".')
    else:
        notes.append(
            "Hits are written to honeypot.log. Test it by opening a trap address yourself."
        )
    return {"files": files, "notes": notes}


def _ssh(response: str, port: int) -> dict[str, Any]:
    code = render("ssh.py.txt", {response}).replace("__PORT__", str(port))
    run = (
        "python3 -m venv honeypot && . honeypot/bin/activate\n"
        "pip install asyncssh\npython ssh_honeypot.py\n"
    )
    notes = [
        "Run it as a normal user, not root, and allow the port in your server's firewall.",
        "Your real SSH keeps working as before. This runs beside it on its own port.",
        "Tries are written to ssh-honeypot.log, passwords included, so keep that file private.",
    ]
    if port == 22:
        notes.insert(
            0,
            "Port 22 is where your real SSH normally listens. Move the real one to another port "
            "and check you can log in there before you use 22, or you could lock yourself out.",
        )
    return {
        "files": [
            _file("ssh_honeypot.py", "New file on your server", code),
            _file("terminal", "Run on your server", run),
        ],
        "notes": notes,
    }
