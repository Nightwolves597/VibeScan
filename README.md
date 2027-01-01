# VibeScan

Local-only vulnerability scanner for vibe-coded projects. Upload a project archive, let Semgrep, Bandit, custom analyzers and a local LLM (Ollama, CPU) find security issues, and read the results in a Flutter web UI. Nothing leaves your machine after the one-time setup.

**Status:** in development. See the design spec in `docs/superpowers/specs/2026-10-16-vibescan-design.md`.

## Download (Windows)

Grab **VibeScan-Setup.exe** from the [Releases](https://github.com/Nightwolves597/VibeScan/releases) page, run it, and open VibeScan from the Desktop shortcut. It installs everything it needs and opens as a normal desktop app, no browser.

## Desktop app features

- **My PC**: on start it reads your CPU, RAM and GPU and tells you which local AI model your machine can run well, then downloads it for you. It also finds local AI you already have (Ollama, LM Studio, Jan, GPT4All, KoboldCpp, llama.cpp and others) and the models you downloaded, and lets you pick any of them to explain your findings: any Ollama model, or any app on this PC with an OpenAI-style local server. Your code is only ever sent to an address on this PC.
- **Attack my app**: point it at your own app running on localhost and it runs safe, read-only probes (SQL injection, XSS, template injection, path traversal, open redirects, leaked secrets, missing headers, open CORS, APIs without login) and grades the result A to F. It only ever targets localhost.
- **Honeypot**: set up a fake SSH, web admin, FTP, Telnet, MySQL or Redis login and see who attacks it, with which usernames and passwords. It can also slow down or block attackers, and it writes ready-to-paste trap code for your own website (Express, Next.js, Flask, FastAPI, Django, PHP) or a fake SSH login for your server.
- **Code scan**: drop in a project zip and get findings from Semgrep, Bandit and the custom analyzers, explained by the local AI.

## What it checks

Injection and SQL injection · XSS, CSRF, SSRF · unsafe payload handling and SVG uploads · weak or hardcoded JWT secrets · insecure session management · missing rate limiting · DoS exposure · open ports, misconfigured services, exposed consoles · insecure protocols · missing or weak MFA · API routes without authentication · SPF/DKIM/DMARC posture.

## Quick start

You need an internet connection **once**, for setup. After that VibeScan runs fully offline; the only network traffic it ever creates is a network scan or live DNS check you start yourself, and replies to whoever connects to a honeypot you opened to your network.

### Windows 10 (22H2 or newer) / Windows 11, 64-bit

1. Get the code, either way:
   - **Download ZIP:** on the GitHub page click **Code → Download ZIP**. Before extracting, right-click the ZIP → **Properties** → tick **Unblock** → **OK** (this stops Windows from flagging every extracted file). Extract so that the folder is `C:\Users\<you>\vibescan` (short path, no spaces, no OneDrive folder). Explorer's **Extract All** proposes a folder named after the ZIP and then nests the project one level deeper (`vibescan-main\vibescan-main`): either delete the proposed `\vibescan-main` from the destination box so the files land in `C:\Users\<you>`, then rename `vibescan-main` to `vibescan`, or open the inner folder and run `setup.cmd` from there. The right folder is the one that contains `setup.cmd`, `run.cmd` and `backend\`. Never run `setup.cmd` from inside the ZIP (it will tell you to extract first).
   - **or `git clone`:** `git clone https://github.com/Nightwolves597/VibeScan.git C:\Users\<you>\vibescan` (install Git with `winget install Git.Git` if needed).
2. Double-click **`setup.cmd`**. A console window opens and walks through the steps; it takes 10-30 minutes depending on your connection. It needs about 15 GB of free disk space on the drive that holds the folder. It ends with a green **Setup complete** line and puts a **VibeScan.lnk** shortcut on your Desktop. If Windows SmartScreen asks, choose **More info → Run anyway** (the scripts are plain text you can read).
3. Double-click **`run.cmd`** (or the Desktop shortcut). Your browser opens `http://127.0.0.1:8000`. Keep the console window open while you use VibeScan; press **Ctrl-C** or close the window to stop (closing the window also stops the backend and an Ollama that `run.cmd` started). Close VibeScan before you run `setup.cmd` again: setup refuses while it is running.

No admin rights are needed. Setup never touches an Ollama you already have installed; if one is running on port 11434 it is reused. Re-running `setup.cmd` is safe (it skips what is already done; `setup.cmd -Force` redoes everything, `setup.cmd -SkipModel` skips the model download).

### macOS / Linux

1. macOS needs [Homebrew](https://brew.sh); Linux needs `curl` (both are used to install Ollama).
2. `git clone https://github.com/Nightwolves597/VibeScan.git ~/vibescan && cd ~/vibescan`
3. `./setup.sh` (flags: `--force`, `--skip-model`, `--dry-run`). On Linux, Ollama's own `install.sh` asks for `sudo` and installs and starts a systemd service (`ollama.service`) that keeps running after VibeScan stops; on macOS Homebrew installs the `ollama` binary and `run.sh` starts and stops it for you.
4. `./run.sh` opens your browser at `http://127.0.0.1:8000`; Ctrl-C stops everything it started.

### What setup downloads (and where it goes)

| What | Size | Where |
|---|---|---|
| `uv` and a private CPython 3.13 | ~60 MB | `~/.local/bin`, `backend/.venv/` |
| Python packages, including Semgrep and Bandit | ~300 MB | `backend/.venv/` |
| Semgrep rule packs (`p/default`, `p/nodejsscan`) | ~3 MB | `backend/rules/vendor/` |
| Ollama (Windows: standalone zip, no installer, no tray app; skipped when one already answers on port 11434) | ~1.4 GB | `.tools/ollama/` (Windows) or Homebrew / `/usr/local` |
| The code model (`qwen2.5-coder:7b` with 15 GiB RAM or more, otherwise `qwen2.5-coder:1.5b`) | 1-5 GB | `data/models/` |

Everything VibeScan writes at run time (database, uploads, workspaces, logs) lives in `data/` inside the repo folder. Deleting `data/` wipes all scan data **and also the downloaded model** (`data/models/`), so run setup again afterwards. If setup reused an Ollama you already had, its model lives in that Ollama's own store instead.

Uninstall: delete the repo folder, the **VibeScan.lnk** shortcut on your Desktop and, if you do not use uv otherwise, the uv files: on Windows `%USERPROFILE%\.local\bin\uv.exe`, `%LOCALAPPDATA%\uv`, `%APPDATA%\uv` and the `%USERPROFILE%\.local\bin` entry that the uv installer added to your user PATH (Settings, System, About, Advanced system settings, Environment Variables); on macOS/Linux `~/.local/bin/uv` and `~/.local/share/uv`. A Linux Ollama installed by setup stays until you remove it (`sudo systemctl disable --now ollama`, then delete the `ollama` binary, user and `/usr/share/ollama`).

Semgrep has no native build for Windows on ARM; those PCs run with Bandit and the built-in checks (the UI says so). Advanced users can run the whole thing inside WSL2 with the macOS/Linux instructions instead.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `setup.cmd` stopped with a red line | Open `setup.log` in the repo folder; the last lines name the failing step. Fix the cause (usually internet or disk space), then double-click `setup.cmd` again; finished steps are skipped. |
| `Run setup.cmd first` / `Run setup.cmd again` (or the `./setup.sh` equivalents) | Setup never finished, `data/capabilities.json` is missing, or `backend/uv.lock` changed after a `git pull`. Run setup again. |
| `Model … is not available in this Ollama` | The model setup pulled is not in the Ollama that answers on port 11434 (for example another Ollama with its own models folder). VibeScan keeps running without AI explanations. Run setup again: it notices the model is missing from the running Ollama and pulls it there (or stop the other Ollama so `run.cmd` starts its own). |
| `VibeScan is running (pid …). Close VibeScan first` | `setup.cmd` found a live `data/run.lock`. Close the VibeScan window (or stop `run.sh`), then run setup again. |
| `VibeScan is already running (pid …)` | Another VibeScan window is open; use it. If none is, the lock is stale: delete `data/run.lock` (this normally happens by itself: the lock records the owner's process and start time, so a lock left by a closed window is ignored even if Windows reuses its pid). While `setup` runs it holds the same lock and `run` says `setup is still running`. |
| `no free port between 8000 and 8010` | Something else is listening on all of those ports. Close other local dev servers and run again. |
| UI says *AI explanations unavailable* / `Ollama did not answer` | Ollama is not reachable on `127.0.0.1:11434`. Windows: check `data/logs/ollama.err`; if `.tools\ollama\ollama.exe` is missing, run `setup.cmd` again or install Ollama from https://ollama.com/download/windows and start it once. macOS/Linux: run `./run.sh` again. |
| Semgrep shows *not available* on an x64 PC | `data/logs/semgrep-smoke.err` has the reason. Run `setup.cmd` again after fixing it; Bandit results are still complete meanwhile. |
| Browser did not open | Open `http://127.0.0.1:8000` (or the port printed in the console) yourself. |
| Anything else | Run `backend\.venv\Scripts\python.exe -I scripts\doctor.py --check-tools` (Windows) or `backend/.venv/bin/python -I scripts/doctor.py --check-tools` and attach its output to your bug report. |

## Safety

Uploaded code is only parsed, never executed, built or installed. Honeypots answer with fixed text only: nothing an attacker sends is run. They listen on this computer only, unless you choose to let other devices in. Network scans run only against a host you confirm you own or are authorized to test. See `SECURITY.md` (coming) for details.

## License

MIT. Third-party scanner rules are downloaded at setup time under their own licenses and are not part of this repository.

The backend depends on dnspython (ISC licence), cryptography (Apache-2.0 or BSD-3-Clause) and AsyncSSH (EPL-2.0 or GPL-2.0-or-later), installed by setup.
