# Building VibeScan-Setup.exe

Needs NSIS 3.09+ (`makensis`). Works on Linux (`apt install nsis`) or Windows.

1. Make a `stage/` folder next to these files that holds the app: everything in the repo except
   `frontend/`, `docs/`, `.git*`, `backend/.venv`, `data/`, `.tools/`, `setup.log`, `.setup-done`
   and `__pycache__` folders.
2. `makensis launcher.nsi`  builds `stage/VibeScan.exe` (the app launcher, with the logo).
3. `makensis installer.nsi` builds `out/VibeScan-Setup.exe` (per-user installer, no admin).

The installer copies the app to `%LOCALAPPDATA%\Programs\VibeScan`, runs `setup.ps1` (Python,
Semgrep, Bandit, Ollama if needed, the local AI model), and adds Desktop and Start menu shortcuts
plus an uninstaller in Settings > Apps.

If you change the UI, rebuild it first with `scripts/build_frontend.sh` (Flutter 3.47.x).
