from collections import Counter

from app.analyzers.detect import detect, package_deps
from app.analyzers.model import ManifestFile


def run(files: dict[str, str]):
    mf = [ManifestFile(rel, None, len(t), []) for rel, t in sorted(files.items())]
    return detect(mf, files.get, Counter())


def test_each_supported_framework_and_its_root():
    d = run(
        {
            "fl/app.py": "from flask import Flask\n\napp = Flask(__name__)\n",
            "fa/main.py": "import fastapi\napp = fastapi.FastAPI(debug=True)\n",
            "dj/manage.py": "#!/usr/bin/env python\n",
            "dj/site/settings.py": "INSTALLED_APPS = []\nROOT_URLCONF = 'site.urls'\n",
            "ex/package.json": '{"dependencies": {"express": "4"}}',
            "ex/server.js": "const app = express();\n",
            "nx/package.json": '{"dependencies": {"next": "14"}}',
            "nx/pages/api/a.ts": "export default function h() {}\n",
            "sk/package.json": '{"devDependencies": {"@sveltejs/kit": "2"}}',
            "nu/package.json": '{"dependencies": {"nuxt3": "3"}}',
        }
    )
    assert [(a.framework, a.root, a.entry_file, a.entry_line) for a in d.apps] == [
        ("django", "dj", "dj/manage.py", 1),
        ("express", "ex", "ex/server.js", 1),
        ("fastapi", "fa", "fa/main.py", 2),
        ("flask", "fl", "fl/app.py", 3),
        ("nuxt", "nu", "nu/package.json", 1),
        ("nextjs", "nx", "nx/pages/api/a.ts", 1),
        ("sveltekit", "sk", "sk/package.json", 1),
    ]


def test_unsupported_markers_sorted_by_file_count():
    d = run(
        {
            "r/app.rb": 'require "sinatra"\npost "/login" do\nend\n',
            "g/main.go": 'http.HandleFunc("/token", h)\n',
            "j/C.java": '@PostMapping("/pay")\n',
            "p/a.php": "<?php echo $_GET['q'];",
            "p/b.php": "<?php $_POST['x'];",
            "p/c.php": "<?php Route::get('/x', f);",
            "k/R.kt": "class R\n",
            "s/main.py": "from starlette.applications import Starlette\napp = Starlette()\n",
        }
    )
    assert [(u["key"], u["files"], u["sample_file"]) for u in d.unsupported] == [
        ("php", 3, "p/a.php"),
        ("sinatra", 1, "r/app.rb"),
        ("spring", 1, "j/C.java"),
        ("go_http", 1, "g/main.go"),
        ("py_other", 1, "s/main.py"),
    ]
    assert d.apps == []


def test_negatives():
    d = run(
        {
            "a/app.rb": 'get "/x" do\nend\n',
            "b/x.py": "app = Flask  # not a call\n",
            "c/package.json": '{"dependencies": {"fastify": "4", "express": "4"}}',
        }
    )
    assert [u["key"] for u in d.unsupported] == [] and [a.framework for a in d.apps] == ["express"]
    assert package_deps("{not json") == set()


def test_settings_module_root_express_without_manifest_and_entry_choice():
    d = run(
        {
            "proj/conf/settings.py": "X = 1\nINSTALLED_APPS = []\nROOT_URLCONF = 'conf.urls'\n",
            "svc/index.js": "const express = require('express')\n\nconst app = express()\n",
            "svc/routes.js": "const r = require('express').Router()\n",
            "web/package.json": '{"dependencies": {"express": "4", "next": "14"}}',
            "web/app/api/x/route.ts": "export async function GET() {}\n",
            "web/lib/a.js": "// nothing\n",
            "web/server.js": "import express from 'express'\nconst app = express()\n",
        }
    )
    assert [(a.framework, a.root, a.entry_file, a.entry_line) for a in d.apps] == [
        ("django", "proj", "proj/conf/settings.py", 2),
        ("express", "svc", "svc/index.js", 3),
        ("nextjs", "web", "web/app/api/x/route.ts", 1),
        ("express", "web", "web/server.js", 2),
    ]


def test_settings_inside_a_manage_py_root_and_one_app_per_root():
    d = run(
        {
            "manage.py": "",
            "conf/settings/base.py": "INSTALLED_APPS = []\nROOT_URLCONF = 'u'\n",
            "a/one.py": "app = Flask(__name__)\n",
            "a/two.py": "other = Quart(__name__)\n",
        }
    )
    assert [(a.framework, a.root, a.entry_file) for a in d.apps] == [
        ("flask", "a", "a/one.py"),
        ("django", ".", "manage.py"),
    ]


def test_rails_nestjs_and_js_other():
    d = run(
        {
            "config/routes.rb": "Rails.application.routes.draw do\nend\n",
            "lib/routes.rb": "Rails.application.routes.draw do\nend\n",
            "n/c.ts": "@Controller('x')\nclass C { @Get(':id') g() {} }\n",
            "n/d.ts": "@Get('x')\n",
            "f/package.json": '{"dependencies": {"fastify": "4"}}',
            "h/package.json": '{"devDependencies": {"@hapi/hapi": "21"}}',
            "t/main.py": "from tornado.web import Application\n",
            "u/main.py": "from aiohttp import web\napp = FastAPI()\n",
        }
    )
    assert [(u["key"], u["files"], u["sample_file"]) for u in d.unsupported] == [
        ("js_other", 2, "f/package.json"),
        ("rails", 1, "config/routes.rb"),
        ("nestjs", 1, "n/c.ts"),
        ("py_other", 1, "t/main.py"),
    ]
    labels = {u["key"]: u["label"] for u in d.unsupported}
    assert labels["js_other"] == "Fastify / Koa / Hono / hapi"


def test_apps_beyond_the_cap_are_dropped_and_counted(monkeypatch):
    import app.analyzers.detect as det

    monkeypatch.setattr(det, "MAX_APPS", 2)
    files = {f"s{i}/app.py": "app = Flask(__name__)\n" for i in range(4)}
    files["gone.py"] = None
    counter = Counter()
    mf = [ManifestFile(rel, None, 1, []) for rel in sorted(files)]
    d = det.detect(mf, files.get, counter)
    assert [a.root for a in d.apps] == ["s0", "s1"] and counter["apps_dropped"] == 2


def test_package_deps_ignores_non_dict_sections_and_oversized_text():
    assert package_deps('{"dependencies": ["express"], "devDependencies": {"next": "1"}}') == {
        "next"
    }
    assert package_deps("[1, 2]") == set()
    assert package_deps(" " * (1024 * 1024 + 1) + "{}") == set()
