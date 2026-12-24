"""Frameworks, app roots and unsupported web-framework markers (spec §5.1).

Everything here reads upload text with timed ``regex`` patterns or ``json.loads``; nothing is
imported or executed.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import regex

from app.analyzers.limits import CONFIG_JSON_MAX_BYTES, MAX_APPS, UNSUPPORTED_SCAN_BYTES
from app.analyzers.model import FRAMEWORKS, ManifestFile
from app.analyzers.textutil import LineIndex, rx_search

UNSUPPORTED = (
    ("sinatra", "Sinatra"),
    ("rails", "Rails"),
    ("spring", "Spring"),
    ("go_http", "Go net/http"),
    ("php", "PHP"),
    ("nestjs", "NestJS"),
    ("js_other", "Fastify / Koa / Hono / hapi"),
    ("py_other", "aiohttp / Tornado / Sanic / Bottle / Falcon / Starlette"),
)


@dataclass(frozen=True)
class AppRoot:
    framework: str
    root: str
    entry_file: str
    entry_line: int


@dataclass(frozen=True)
class Detected:
    apps: list[AppRoot]
    unsupported: list[dict]  # {key, label, files, sample_file}


# Line anchors use `[ \t]*` rather than `\s*`: under MULTILINE `^\s*` spans blank lines, which
# is quadratic on whitespace-heavy files (same rule as app.intake.inventory).
_PY_CTOR = {
    "flask": regex.compile(r"^[ \t]*(\w+)\s*=\s*(?:\w+\.)?(Flask|Quart)\(", regex.M),
    "fastapi": regex.compile(r"^[ \t]*(\w+)\s*=\s*(?:\w+\.)?(FastAPI)\(", regex.M),
}
_DJ_INSTALLED = regex.compile(r"^[ \t]*INSTALLED_APPS\b", regex.M)
_DJ_URLCONF = regex.compile(r"^[ \t]*ROOT_URLCONF\b", regex.M)
_JS_EXPRESS_IMPORT = regex.compile(r"""require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]""")
_JS_EXPRESS_CALL = regex.compile(r"(?<![\w$.])express\s*\(")

_SINATRA_REQUIRE = regex.compile(r"""^[ \t]*require\s+['"]sinatra['"]""", regex.M)
_SINATRA_ROUTE = regex.compile(r"""^[ \t]*(?:get|post|put|patch|delete)\s+['"]/""", regex.M)
_RAILS_DRAW = regex.compile(r"Rails\.application\.routes\.draw")
_SPRING = regex.compile(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b")
_GO_HTTP = regex.compile(
    r"""\bhttp\.HandleFunc\(|\bmux\.HandleFunc\(|\.(?:GET|POST|PUT|DELETE)\(\s*"/"""
)
_PHP = regex.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|Route::(?:get|post|put|delete)\(")
_NEST_CONTROLLER = regex.compile(r"@Controller\(")
_NEST_ROUTE = regex.compile(r"@(?:Get|Post|Put|Patch|Delete)\(")
_PY_OTHER_MODS = r"(?:aiohttp\.web|tornado\.web|sanic|bottle|falcon)(?!\w)"
_PY_OTHER_IMPORT = regex.compile(
    rf"^[ \t]*(?:from[ \t]+{_PY_OTHER_MODS}|import[ \t]+{_PY_OTHER_MODS}"
    r"|from[ \t]+(?:aiohttp|tornado)[ \t]+import[ \t]+[^\n]*\bweb\b)",
    regex.M,
)
_STARLETTE_CTOR = regex.compile(r"\bStarlette\(")
_FASTAPI_CTOR = regex.compile(r"\bFastAPI\(")
_JS_OTHER_DEPS = frozenset({"fastify", "koa", "hono", "@hapi/hapi"})

_JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_PKG_FRAMEWORKS = (
    ("express", ("express",)),
    ("nextjs", ("next",)),
    ("sveltekit", ("@sveltejs/kit",)),
    ("nuxt", ("nuxt", "nuxt3")),
)


def package_deps(text: str) -> set[str]:
    """Names in ``dependencies`` ∪ ``devDependencies``; malformed or oversized JSON → set()."""
    if len(text) > CONFIG_JSON_MAX_BYTES:
        return set()
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    deps: set[str] = set()
    if isinstance(doc, dict):
        for key in ("dependencies", "devDependencies"):
            section = doc.get(key)
            if isinstance(section, dict):
                deps.update(section)
    return deps


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else "."


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def _under(rel: str, root: str) -> bool:
    return root == "." or rel.startswith(root + "/")


def _within(path_dir: str, root: str) -> bool:
    return root == "." or path_dir == root or path_dir.startswith(root + "/")


def _local(rel: str, root: str) -> str:
    return rel if root == "." else rel[len(root) + 1 :]


def _is_route_file(framework: str, local: str) -> bool:
    """True for a file in the framework's conventional route directories (spec §5.3.5-§5.3.7)."""
    lower = local.lower()
    if not lower.endswith(_JS_SUFFIXES):
        return False
    base = _base(local)
    if framework == "nextjs":
        if local.startswith(("pages/api/", "src/pages/api/")):
            return True
        return local.startswith(("app/", "src/app/")) and base in ("route.js", "route.ts")
    if framework == "sveltekit":
        return local.startswith("src/routes/") and base in (
            "+server.js",
            "+server.ts",
            "+page.server.js",
            "+page.server.ts",
        )
    if framework == "nuxt":
        return local.startswith(("server/api/", "server/routes/"))
    return False


def _first_line(rx: regex.Pattern, text: str, counter: Counter, group: int = 0) -> int | None:
    match = rx_search(rx, text, counter)
    if match is None:
        return None
    return LineIndex(text).line_of(match.start(group))


def _unsupported_key(rel: str, head: str, counter: Counter) -> str | None:
    """The §5.1 unsupported-framework key this file's first 64 KiB matches, if any."""
    lower = rel.lower()

    def hit(rx: regex.Pattern) -> bool:
        return rx_search(rx, head, counter) is not None

    if lower.endswith(".rb"):
        if (lower == "config/routes.rb" or lower.endswith("/config/routes.rb")) and hit(
            _RAILS_DRAW
        ):
            return "rails"
        if hit(_SINATRA_REQUIRE) and hit(_SINATRA_ROUTE):
            return "sinatra"
    elif lower.endswith((".java", ".kt")):
        if hit(_SPRING):
            return "spring"
    elif lower.endswith(".go"):
        if hit(_GO_HTTP):
            return "go_http"
    elif lower.endswith(".php"):
        if hit(_PHP):
            return "php"
    elif lower.endswith(".ts"):
        if hit(_NEST_CONTROLLER) and hit(_NEST_ROUTE):
            return "nestjs"
    elif lower.endswith(".py"):
        if (hit(_PY_OTHER_IMPORT) or hit(_STARLETTE_CTOR)) and not hit(_FASTAPI_CTOR):
            return "py_other"
    return None


def detect(
    files: Sequence[ManifestFile], read: Callable[[str], str | None], counter: Counter
) -> Detected:
    """App roots of the supported frameworks and markers of unsupported ones (spec §5.1)."""
    # (framework, root) -> (entry_file, entry_line); the first hit in sorted file order wins.
    entries: dict[tuple[str, str], tuple[str, int]] = {}
    manage_roots: list[str] = []
    settings: list[tuple[str, str, int]] = []  # (root, file, INSTALLED_APPS line)
    packages: dict[str, set[str]] = {}  # package.json directory -> deps
    js_facts: list[tuple[str, bool, int | None]] = []  # (file, imports express, express() line)
    hits: dict[str, list[str]] = {key: [] for key, _ in UNSUPPORTED}

    for mf in sorted(files, key=lambda f: f.rel):
        rel = mf.rel.replace("\\", "/")
        lower = rel.lower()
        base = _base(rel)
        is_py, is_js = lower.endswith(".py"), lower.endswith(_JS_SUFFIXES)
        is_pkg = base == "package.json"
        if not (is_py or is_js or is_pkg or lower.endswith((".rb", ".java", ".kt", ".go", ".php"))):
            continue
        text = read(mf.rel)
        if text is None:
            continue
        key = _unsupported_key(rel, text[:UNSUPPORTED_SCAN_BYTES], counter)
        if key is not None:
            hits[key].append(rel)
        if is_pkg:
            deps = package_deps(text)
            packages[_dir(rel)] = deps
            if deps & _JS_OTHER_DEPS and "express" not in deps:
                hits["js_other"].append(rel)
        elif is_py:
            for framework, rx in _PY_CTOR.items():
                line = _first_line(rx, text, counter, group=2)
                if line is not None:
                    entries.setdefault((framework, _dir(rel)), (rel, line))
            if base == "manage.py":
                manage_roots.append(_dir(rel))
                entries.setdefault(("django", _dir(rel)), (rel, 1))
            else:
                line = _first_line(_DJ_INSTALLED, text, counter)
                if line is not None and rx_search(_DJ_URLCONF, text, counter) is not None:
                    settings.append((_dir(_dir(rel)), rel, line))
        elif is_js:
            imports = rx_search(_JS_EXPRESS_IMPORT, text, counter) is not None
            js_facts.append((rel, imports, _first_line(_JS_EXPRESS_CALL, text, counter)))

    for root, rel, line in settings:  # a settings module counts only outside a manage.py root
        if not any(_within(_dir(rel), mr) for mr in manage_roots):
            entries.setdefault(("django", root), (rel, line))

    def nearest_package(rel: str) -> str | None:
        d = _dir(rel)
        while True:
            if d in packages:
                return d
            if d == ".":
                return None
            d = _dir(d)

    for pkg_dir, deps in sorted(packages.items()):
        for framework, names in _PKG_FRAMEWORKS:
            if not deps.intersection(names):
                continue
            entry = (pkg_dir + "/package.json" if pkg_dir != "." else "package.json", 1)
            if framework == "express":
                for rel, _imports, call_line in js_facts:
                    if call_line is not None and nearest_package(rel) == pkg_dir:
                        entry = (rel, call_line)
                        break
            else:
                for rel, _imports, _call in js_facts:
                    if _under(rel, pkg_dir) and _is_route_file(framework, _local(rel, pkg_dir)):
                        entry = (rel, 1)
                        break
            entries.setdefault((framework, pkg_dir), entry)

    for rel, imports, call_line in js_facts:  # Express without a manifest that lists it
        owner = nearest_package(rel)
        if (
            imports
            and call_line is not None
            and (owner is None or "express" not in packages[owner])
        ):
            entries.setdefault(("express", _dir(rel)), (rel, call_line))

    apps = sorted(
        (AppRoot(fw, root, entry[0], entry[1]) for (fw, root), entry in entries.items()),
        key=lambda a: (a.entry_file, a.entry_line, FRAMEWORKS.index(a.framework), a.root),
    )
    if len(apps) > MAX_APPS:
        counter["apps_dropped"] += len(apps) - MAX_APPS
        apps = apps[:MAX_APPS]

    order = {key: i for i, (key, _) in enumerate(UNSUPPORTED)}
    unsupported = sorted(
        (
            {"key": key, "label": label, "files": len(hits[key]), "sample_file": hits[key][0]}
            for key, label in UNSUPPORTED
            if hits[key]
        ),
        key=lambda u: (-u["files"], order[u["key"]]),
    )
    return Detected(apps=apps, unsupported=unsupported)
