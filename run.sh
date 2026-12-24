#!/usr/bin/env bash
# Start VibeScan: Ollama (reused or started), the backend on 127.0.0.1, and your browser.
#
# Usage: ./run.sh [--dry-run] [--no-browser]
#   --dry-run     check .setup-done and the lock, then print the remaining steps without starting anything
#   --no-browser  do not open the browser (prints the URL instead)
#
# Ctrl-C stops the backend, and Ollama only if this script started it. Never calls uv.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$REPO_ROOT/backend"
DATA_DIR="${VIBESCAN_DATA_DIR:-$REPO_ROOT/data}"
VENV_PY="$BACKEND/.venv/bin/python"
OLLAMA_URL="http://127.0.0.1:11434"
LOCK_FILE="$DATA_DIR/run.lock"
DRY_RUN=0
NO_BROWSER=0
PORT=""
BACKEND_PID=""
OLLAMA_PID=""
STARTED_OLLAMA=0
HAVE_LOCK=0

usage() { sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --no-browser) NO_BROWSER=1 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$arg" >&2; usage >&2; exit 64 ;;
  esac
done

export PATH="${HOME:-/tmp}/.local/bin:$PATH"
# OLLAMA_MODELS is applied only to an Ollama this script starts (see ensure_ollama), never to one
# that is already running or that setup reused.
export OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1
export OLLAMA_HOST="127.0.0.1:11434"

log()    { printf '[run] %s\n' "$*"; }
warn()   { printf '[run] WARNING: %s\n' "$*" >&2; }
die()    { local code="$1"; shift; printf '[run] ERROR: %s\n' "$*" >&2; exit "$code"; }
detail() { printf '  -> %s\n' "$*"; }

# VIBESCAN_OLLAMA_URL is a test seam; users never need it. Only a loopback address is accepted, so a stray value
# cannot send model traffic (code snippets from scanned projects) to another machine.
if [ -n "${VIBESCAN_OLLAMA_URL:-}" ]; then
  url_re='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?/?$'
  if [[ "$VIBESCAN_OLLAMA_URL" =~ $url_re ]]; then
    OLLAMA_URL="${VIBESCAN_OLLAMA_URL%/}"
  else
    warn "ignoring VIBESCAN_OLLAMA_URL: only http://127.0.0.1, http://localhost or http://[::1] (optional port) is accepted; using $OLLAMA_URL"
  fi
fi
step() {
  if [ "$DRY_RUN" -eq 1 ]; then printf '[dry-run] step %s: %s\n' "$1" "$2"; else log "step $1: $2"; fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else "$VENV_PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

# marker_field <key>: value of a .setup-done key; "__absent__" when the key is missing, "" when null or unreadable.
marker_field() {
  "$VENV_PY" -X utf8 -I -c 'import json, sys
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    doc = {}
value = doc.get(sys.argv[2], "__absent__") if isinstance(doc, dict) else "__absent__"
print("" if value is None else value)' "$REPO_ROOT/.setup-done" "$1" 2>/dev/null || true
}

check_setup() {
  step 1 "check .setup-done against backend/uv.lock"
  [ -f "$REPO_ROOT/.setup-done" ] || die 2 "VibeScan is not set up yet. Run ./setup.sh first."
  [ -x "$VENV_PY" ] || die 2 "backend/.venv is missing. Run ./setup.sh again."
  [ -f "$DATA_DIR/capabilities.json" ] || die 2 "data/capabilities.json is missing (setup did not finish its scanner checks). Run ./setup.sh again."
  local want have
  want="$(sha256_file "$BACKEND/uv.lock")"
  have="$(sed -n 's/.*"uv_lock_sha256": *"\([0-9a-f]*\)".*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  if [ -z "$have" ] || [ "$have" != "$want" ]; then
    die 2 "backend/uv.lock changed since setup (dependencies were updated). Run ./setup.sh again."
  fi
  detail "ok"
}

# ---- run.lock -----------------------------------------------------------------------------------
# One line: "pid=<pid> start=<unix seconds the owner started> kind=<run|setup>". Closing the terminal can leave
# the file behind and pids get reused, so a lock is held only while a bash/sh process with that pid exists and
# started within 5 s of the recorded time. Anything else is stale. An old lock holding just a pid is held only
# by a shell that started before the file was last written. (Same rules as run.ps1; kept in both shell scripts
# on purpose so each stays a single self-contained file.)
#
# Why 5 s and a cwd check: a process start time here is "now minus ps elapsed time", so it moves with the wall
# clock. An NTP step (or a manual date change) after the lock was written makes a live owner look like a reused
# pid. Rather than parse boot-relative counters differently on Linux and macOS, the tolerance is widened from 2 to
# 5 s (covers rounding and small steps), and a bigger mismatch is still accepted as "held" when the live bash/sh
# has this repo as its working directory (/proc/<pid>/cwd, or lsof on macOS). The worst case of that rule is a
# false "held" (an unrelated shell sitting in the repo that got the same pid), and the message says how to
# delete the lock; a false "stale" would let a second instance start.
proc_name() {  # command name of a live pid; nothing when it is not running
  local n
  n="$(ps -o comm= -p "$1" 2>/dev/null || true)"
  n="${n##*/}"; n="${n#-}"; n="${n%% *}"
  printf '%s' "$n"
}

proc_start_epoch() {  # unix seconds a live pid started (now minus ps elapsed time); nothing when it is not running
  local et
  et="$(ps -o etime= -p "$1" 2>/dev/null | tr -d ' ' || true)"
  [ -n "$et" ] || return 0
  awk -v now="$(date +%s)" -v et="$et" 'BEGIN {
    n = split(et, a, /[-:]/)
    if (index(et, "-") > 0) { d = a[1]; h = a[2]; m = a[3]; s = a[4] }
    else if (n == 3) { d = 0; h = a[1]; m = a[2]; s = a[3] }
    else { d = 0; h = 0; m = a[1]; s = a[2] }
    printf "%d", now - (((d * 24 + h) * 60 + m) * 60 + s)
  }'
}

proc_cwd() {  # working directory of a live pid (Linux /proc, else lsof); nothing when unknown
  local d lsof_bin
  d="$(readlink "/proc/$1/cwd" 2>/dev/null || true)"
  if [ -z "$d" ]; then
    lsof_bin="$(command -v lsof 2>/dev/null || true)"
    if [ -z "$lsof_bin" ] && [ -x /usr/sbin/lsof ]; then lsof_bin=/usr/sbin/lsof; fi  # macOS keeps it outside the minimal PATH
    if [ -n "$lsof_bin" ]; then d="$("$lsof_bin" -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -n1 || true)"; fi
  fi
  printf '%s' "$d"
}

repo_physical() { (cd "$REPO_ROOT" && pwd -P); }

file_mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null || true; }

lock_status() {  # prints: free | held <pid> <kind> | stale <reason>
  if [ ! -f "$LOCK_FILE" ]; then echo free; return 0; fi
  local raw owner start="" kind="run" legacy=0 re_new re_old name live_start written diff
  raw="$(head -c 200 "$LOCK_FILE" 2>/dev/null | tr -d '\r' | head -n1 || true)"
  re_new='^pid=([0-9]{1,10})[[:space:]]+start=([0-9]{1,12})([[:space:]]+kind=([a-z]+))?[[:space:]]*$'
  re_old='^[[:space:]]*([0-9]{1,10})[[:space:]]*$'
  if [[ "$raw" =~ $re_new ]]; then
    owner="${BASH_REMATCH[1]}"; start="${BASH_REMATCH[2]}"
    if [ -n "${BASH_REMATCH[4]:-}" ]; then kind="${BASH_REMATCH[4]}"; fi
  elif [[ "$raw" =~ $re_old ]]; then
    owner="${BASH_REMATCH[1]}"; legacy=1
  else
    echo "stale the lock file is empty or unreadable"; return 0
  fi
  owner=$((10#$owner))
  if ! command -v ps >/dev/null 2>&1; then  # no ps: all we can check is that the pid exists
    if kill -0 "$owner" 2>/dev/null; then echo "held $owner $kind"; else echo "stale pid $owner is not running"; fi
    return 0
  fi
  name="$(proc_name "$owner")"
  if [ -z "$name" ]; then echo "stale pid $owner is not running"; return 0; fi
  case "$name" in
    bash|sh|dash) ;;
    *) echo "stale pid $owner now belongs to another program ($name)"; return 0 ;;
  esac
  live_start="$(proc_start_epoch "$owner")"
  if [ "$legacy" -eq 1 ]; then
    written="$(file_mtime "$LOCK_FILE")"
    if [ -z "$live_start" ] || [ -z "$written" ] || [ "$live_start" -gt $((written + 5)) ]; then
      echo "stale pid $owner started after this old-format lock was written"; return 0
    fi
    echo "held $owner run"; return 0
  fi
  start=$((10#$start))
  diff=$((live_start - start))
  if [ "$diff" -lt 0 ]; then diff=$((-diff)); fi
  if [ -z "$live_start" ] || [ "$diff" -gt 5 ]; then
    # Not proof of a reused pid (see the clock-step note above): a live shell working in this repo is the owner.
    if [ -n "$live_start" ] && [ "$(proc_cwd "$owner")" = "$(repo_physical)" ]; then echo "held $owner $kind"; return 0; fi
    echo "stale pid $owner was reused by a different shell"; return 0
  fi
  echo "held $owner $kind"
}

write_lock() {  # write_lock <kind>: pid plus this shell's start time
  local start
  start="$(proc_start_epoch "$$")"
  mkdir -p "$DATA_DIR"
  if [ -n "$start" ]; then printf 'pid=%s start=%s kind=%s\n' "$$" "$start" "$1" >"$LOCK_FILE"
  else printf '%s\n' "$$" >"$LOCK_FILE"; fi
  HAVE_LOCK=1
}

lock_owner_pid() {
  awk 'NR == 1 { if ($1 ~ /^pid=[0-9]+$/) { sub(/^pid=/, "", $1); print $1 } else if ($1 ~ /^[0-9]+$/) { print $1 } }' "$LOCK_FILE" 2>/dev/null || true
}

release_lock() {
  if [ "$HAVE_LOCK" -eq 1 ] && [ -f "$LOCK_FILE" ] && [ "$(lock_owner_pid)" = "$$" ]; then
    rm -f "$LOCK_FILE"
  fi
  HAVE_LOCK=0
}

take_lock() {
  step 2 "single-instance lock $LOCK_FILE"
  local status rest held_pid kind
  status="$(lock_status)"
  case "$status" in
    free)  detail "free" ;;
    stale*) detail "stale lock (${status#stale }); reclaiming it" ;;
    held*)
      rest="${status#held }"; held_pid="${rest%% *}"; kind="${rest#* }"
      if [ "$kind" = setup ]; then
        die 3 "setup is still running (pid $held_pid). Wait for it to finish, then start VibeScan again."
      fi
      die 3 "VibeScan is already running (pid $held_pid). Use that window, or stop it first. If no VibeScan window is open, delete $LOCK_FILE."
      ;;
  esac
  if [ "$DRY_RUN" -eq 1 ]; then return 0; fi
  write_lock run
}

ollama_reachable() { curl -fsS --max-time 2 "$OLLAMA_URL/api/tags" >/dev/null 2>&1; }

# Warn when the model setup pulled is not in the Ollama that answers now (e.g. a different models dir).
check_model() {
  local model tags
  model="$(marker_field model)"
  case "$model" in ''|__absent__) return 0 ;; esac
  tags="$(curl -fsS --max-time 5 "$OLLAMA_URL/api/tags" 2>/dev/null || true)"
  [ -n "$tags" ] || return 0
  if ! printf '%s' "$tags" | grep -qF "\"$model\""; then
    warn "Model $model is not available in this Ollama - run ./setup.sh again. Continuing without AI explanations."
  fi
}

# resolve_models_dir: the models dir for an Ollama this script starts, nothing when setup reused someone else's
# Ollama (its own store: OLLAMA_MODELS must stay unset). The marker holds only a flag, never an absolute path:
# the folder may have been moved since setup and the models always live in <data>/models. Older markers: no field
# at all means data/models; the old absolute ollama_models_dir counts as "in data" when set, "reused" when null.
resolve_models_dir() {
  local flag legacy
  flag="$(marker_field ollama_models_in_data)"
  case "$flag" in
    True) printf '%s' "$DATA_DIR/models"; return 0 ;;
    False) return 0 ;;
  esac
  legacy="$(marker_field ollama_models_dir)"
  case "$legacy" in
    '') ;;
    *) printf '%s' "$DATA_DIR/models" ;;
  esac
}

ollama_env_text() {
  local models text="OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1"
  models="$(resolve_models_dir)"
  if [ -n "$models" ]; then text="$text OLLAMA_MODELS=$models"
  else text="$text (OLLAMA_MODELS stays unset: setup reused an Ollama with its own models store)"; fi
  printf '%s' "$text"
}

ensure_ollama() {
  step 3 "ensure Ollama (reuse $OLLAMA_URL or start ollama serve with $(ollama_env_text))"
  if [ "$DRY_RUN" -eq 1 ]; then
    if ollama_reachable; then detail "Ollama already answers; would reuse it"; else detail "nothing answers; would start ollama serve and wait <= 30 s"; fi
    return 0
  fi
  if ollama_reachable; then log "reusing the running Ollama at $OLLAMA_URL"; check_model; return 0; fi
  if ! command -v ollama >/dev/null 2>&1; then
    warn "ollama is not installed; AI explanations will be unavailable (run ./setup.sh to install it)"
    return 0
  fi
  mkdir -p "$DATA_DIR/logs"
  local models_dir
  models_dir="$(resolve_models_dir)"
  if [ -n "$models_dir" ]; then
    OLLAMA_MODELS="$models_dir" nohup ollama serve >"$DATA_DIR/logs/ollama.log" 2>&1 &
  else
    nohup ollama serve >"$DATA_DIR/logs/ollama.log" 2>&1 &
  fi
  OLLAMA_PID=$!
  STARTED_OLLAMA=1
  local i
  for i in $(seq 1 30); do
    if ollama_reachable; then log "Ollama started (pid $OLLAMA_PID)"; check_model; return 0; fi
    sleep 1
  done
  warn "Ollama did not answer within 30 s; starting the backend anyway (AI explanations unavailable until it does)"
}

port_free() {  # true when nothing listens on 127.0.0.1:$1
  "$VENV_PY" -X utf8 -I -c 'import socket, sys
s = socket.socket(); s.settimeout(0.3)
rc = s.connect_ex(("127.0.0.1", int(sys.argv[1]))); s.close()
sys.exit(1 if rc == 0 else 0)' "$1"
}

pick_port() {
  step 4 "pick the first free port in 8000-8010"
  if [ "$DRY_RUN" -eq 1 ]; then detail "would probe 127.0.0.1:8000..8010 with the venv python"; return 0; fi
  local p
  for p in $(seq 8000 8010); do
    if port_free "$p"; then PORT="$p"; detail "port $PORT"; return 0; fi
  done
  die 4 "no free port between 8000 and 8010; close other local servers and try again"
}

start_backend() {
  step 5 "start $VENV_PY -m uvicorn app.main:app --host 127.0.0.1 --port ${PORT:-<port>}"
  if [ "$DRY_RUN" -eq 1 ]; then return 0; fi
  (cd "$BACKEND" && exec "$VENV_PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT") &
  BACKEND_PID=$!
}

browser_opener() {  # prints the opener to use, or nothing; /usr/bin/open on Debian/Ubuntu is openvt, not a browser
  if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ] && command -v open >/dev/null 2>&1; then echo open
  elif command -v xdg-open >/dev/null 2>&1; then echo xdg-open
  fi
}

wait_health_and_open() {
  step 6 "wait for /api/health (<= 60 s) and open the browser"
  if [ "$DRY_RUN" -eq 1 ]; then
    local probe
    probe="$(browser_opener)"
    if [ -n "$probe" ]; then detail "would open the URL with: $probe"
    else detail "would print the URL (no opener found)"; fi
    return 0
  fi
  local url="http://127.0.0.1:$PORT" i opener
  for i in $(seq 1 60); do
    if curl -fsS --max-time 2 "$url/api/health" >/dev/null 2>&1; then
      log "VibeScan is running at $url"
      opener=""
      if [ "$NO_BROWSER" -eq 0 ]; then opener="$(browser_opener)"; fi
      # A missing or broken browser opener must never stop the service.
      if [ -n "$opener" ]; then "$opener" "$url" >/dev/null 2>&1 || log "open $url in your browser"
      else log "open $url in your browser"; fi
      return 0
    fi
    if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
      die 5 "the backend exited before answering /api/health; see the output above"
    fi
    sleep 1
  done
  die 5 "the backend did not answer /api/health within 60 s"
}

cleanup() {
  local rc=$?
  trap - INT TERM EXIT
  if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill -TERM "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
  if [ "$STARTED_OLLAMA" -eq 1 ] && [ -n "$OLLAMA_PID" ]; then
    kill -TERM "$OLLAMA_PID" 2>/dev/null || true
  fi
  release_lock
  if [ "$DRY_RUN" -eq 0 ]; then log "stopped"; fi
  # Also reached from INT/TERM mid-startup: without exiting here the script would carry on
  # (start Ollama or uvicorn) after the lock was already released.
  exit "$rc"
}

main() {
  check_setup
  take_lock
  trap cleanup INT TERM EXIT
  ensure_ollama
  pick_port
  start_backend
  wait_health_and_open
  step 7 "on exit: stop uvicorn, stop Ollama only if this script started it, remove $LOCK_FILE"
  if [ "$DRY_RUN" -eq 1 ]; then printf '[dry-run] nothing was started\n'; return 0; fi
  log "press Ctrl-C to stop"
  # Ctrl-C / SIGTERM run cleanup (trap) and exit; getting past `wait` means the backend ended by itself.
  local backend_rc=0
  wait "$BACKEND_PID" || backend_rc=$?
  BACKEND_PID=""
  die 6 "the backend stopped unexpectedly (exit code $backend_rc); see the output above"
}

main "$@"
