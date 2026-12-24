# VibeShop: a deliberately vulnerable sample project for VibeScan

> **WARNING: INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY, RUN, BUILD OR APPLY ANY OF IT.**
>
> Everything here is written to trip static security scanners (Bandit and Semgrep, as used by
> VibeScan). The code looks plausible and "vibe-coded", but it is full of SQL injection, command
> injection, unsafe deserialisation, disabled TLS checks, hard-coded secrets and open infrastructure.
> Every secret, key, password and token is **FAKE** (for example `sk_test_FAKE_DO_NOT_USE_0000`,
> `AKIAFAKEFAKEFAKEFAKE`, `FAKEsecretDoNotUse0000...`). None of them works anywhere, and none uses a
> real provider's live-key or checksum format. Hostnames use the reserved `.invalid` TLD.

The made-up product is **VibeShop**, a small online shop with notes and reviews, split into sub-apps
the way an AI assistant might scaffold them one prompt at a time.

## Layout

| Path | Language / file type | What it is |
|---|---|---|
| `apps/storefront-flask/` | Python (Flask), Jinja HTML, Dockerfile, requirements.txt | Storefront: search, login, cart, imports |
| `apps/storefront-flask/utils/money.py` | Python | **Clean control file.** No scanner should flag it |
| `apps/orders-fastapi/` | Python (FastAPI), OpenAPI YAML, pyproject.toml | Orders service and webhook |
| `apps/admin-django/` | Python (Django), Django HTML template | Admin panel: settings, views, templates |
| `apps/api-express/` | JavaScript (Express), EJS, Dockerfile, package.json | Public API: auth, files, notes (Mongo) |
| `apps/web-next/` | TypeScript (`.ts`, `.tsx`), JavaScript (`.jsx`), tsconfig.json | Next.js pages, API routes, React component |
| `apps/legacy-php/` | PHP | The "old site": catalogue and login |
| `apps/inventory-go/` | Go | Inventory HTTP service |
| `apps/payments-java/` | Java (Spring), `.properties`, pom.xml | Payments controller and JWT service |
| `apps/receipts-kotlin/` | Kotlin, Gradle Kotlin DSL | Receipt printing service |
| `apps/reviews-ruby/` | Ruby (Sinatra), Gemfile | Product reviews |
| `infra/` | Kubernetes YAML, nginx `.conf`, Terraform HCL, AWS policy JSON | Deployment |
| `docker-compose.yml` | YAML | Local stack |
| `.github/workflows/` | GitHub Actions YAML | CI and deploy |
| `static/` | HTML, SVG | Landing page and a user-uploaded SVG avatar |
| `config/feature-flags.json` | JSON | App config |
| `scripts/deploy.sh` | Shell | "One-click" deploy |
| `db/seed.sql` | SQL | Seed data |
| `.env.example` | dotenv | Example environment |
| `tests/` | Python, JavaScript | Test files (VibeScan still scans `tests/`) |

## Which file targets which VibeScan category

| Category | Targeted in |
|---|---|
| Injection / SQLi | every `apps/*` service (string-built SQL, `shell=True`, `exec`, `eval`, `$where`, SSTI), `.github/workflows/ci.yml` (script injection) |
| XSS / CSRF / SSRF | Flask/Django/FastAPI views and templates, `api-express/server.js`, `views/profile.ejs`, `web-next/pages/product/[id].tsx`, `pages/api/preview.ts`, `components/Reviews.jsx`, PHP, Go `labelHandler`, Java `proxy`, Ruby, `static/landing.html`, nginx `proxy_pass http://$arg_backend` |
| Payload handling / SVG | `pickle.loads`, `yaml.load`, `marshal.loads`, XML without defusedxml (Flask, FastAPI), `node-serialize`, path traversal (`routes/files.js`), PHP `unserialize`/`include $_GET`, Java `ObjectInputStream`/XXE, Ruby `Marshal.load`/`YAML.load`, Go gzip, `static/uploads/avatar.svg` (embedded `<script>`, `onload`) |
| JWT secrets & verification | Flask `app.py`/`auth.py`, FastAPI webhook, `routes/auth.js`, `pages/api/session.ts`, `lib/auth.ts`, Go `tokenHandler`, Java `TokenService.java`, Ruby `/login` and `/me`, `.env.example`, `avatar.svg`, `tests/api.test.js` |
| Session management | Flask `set_cookie`, Django settings and `set_cookie`, `express-session`/`cookie-session` options, Go `http.Cookie`, Java/Kotlin `Cookie`, `random`/`Math.random`/`math/rand` tokens |
| Rate limiting | login/reset routes in every service have no limiter (no static detector in this VibeScan version) |
| DoS | `requests` without timeouts, `bodyParser` 500mb limit, catastrophic email regex and `new RegExp(user input)`, Go gzip bomb, Ruby divide by zero, Django REST framework without throttling |
| Exposure / consoles / misconfiguration | `debug=True`, `0.0.0.0`, Django `DEBUG`/`ALLOWED_HOSTS`, CORS `*`, hard-coded passwords, Dockerfiles, `docker-compose.yml`, `infra/k8s/deployment.yaml`, Spring actuator `include=*`, Terraform, S3 policy JSON, GitHub Actions, `.env.example`, `db/seed.sql`, `config/feature-flags.json` |
| Insecure protocols | `verify=False`, `InsecureSkipVerify`, TLSv1, MD5/SHA1, DES/ECB, `telnetlib`/`ftplib`, plain-HTTP links and listeners, nginx `ssl_protocols TLSv1`, trust-all `X509TrustManager`, `ws://` |
| MFA | `auth.py` `check_otp` bypass, `feature-flags.json` `mfaRequired: false` (no static detector in this VibeScan version) |
| API misplacement / missing auth | unauthenticated delete/seed routes, `postMessage(..., '*')` and unchecked `message` origin in `Reviews.jsx`, OpenAPI basic auth and `x-openai-isConsequential: false`, Terraform public RDS/EC2 |
| Email auth (SPF/DKIM/DMARC) | not applicable to source code; skipped |

## Expected scanner coverage

* **Bandit** reads the `.py` files only.
* **Semgrep** (vendored `p/default` and `p/nodejsscan` packs) reads Python, JavaScript, TypeScript,
  PHP, Ruby, Go, Java, Kotlin, YAML, JSON, Dockerfile, Shell, HTML, HCL (`.tf`) and nginx `.conf`;
  its regex secret rules also read SQL, SVG, `.env` and other text files.
* Dependency manifests (`requirements.txt`, `package.json`, `go.mod`, `pom.xml`, `Gemfile`) pin
  old versions, but VibeScan has no dependency (SCA) scanner, so they are not expected to produce
  findings.
