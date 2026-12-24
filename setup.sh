#!/usr/bin/env bash
# VibeScan one-time setup for macOS and Linux.
#
# Usage: ./setup.sh [--force] [--skip-model] [--dry-run]
#   --force       redo every step even if .setup-done matches backend/uv.lock
#   --skip-model  do not pull or calibrate the Ollama model
#   --dry-run     print each step without downloading, installing or writing anything
#
# Everything is logged to <repo>/setup.log. Safe to re-run: every step checks before it acts.
# Refuses to run while VibeScan or another setup is running (data/run.lock held by a live shell), and holds
# that lock itself while it works so ./run.sh waits.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$REPO_ROOT/backend"
DATA_DIR="${VIBESCAN_DATA_DIR:-$REPO_ROOT/data}"
VENV_PY="$BACKEND/.venv/bin/python"
OLLAMA_URL="http://127.0.0.1:11434"
MIN_OLLAMA="0.40.4"
MIN_UV="0.11.0"
UV_VERSION="0.11.14"
UV_INSTALL_URL="https://astral.sh/uv/$UV_VERSION/install.sh"
MIN_FREE_GB=15  # VIBESCAN_MIN_FREE_GB overrides it (advanced / tests); validated below
LOCK_FILE="$DATA_DIR/run.lock"
LOG_FILE="$REPO_ROOT/setup.log"
OS_NAME="$(uname -s)"
# `python -m semgrep` is deprecated in Semgrep 1.181; this is the sanctioned entrypoint.
SEMGREP_ENTRY='from semgrep.console_scripts.entrypoint import main; main()'

FORCE=0
SKIP_MODEL=0
DRY_RUN=0
STARTED_OLLAMA=0
HAVE_LOCK=0
OLLAMA_PID=""
MODEL_TAG=""
PYTHON_VERSION=""
BANDIT_VERSION=""
SEMGREP_VERSION=""
OLLAMA_VERSION=""
OLLAMA_REUSED=0
OLLAMA_MODELS_IN_DATA=0

usage() { sed -n '2,9p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --skip-model) SKIP_MODEL=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$arg" >&2; usage >&2; exit 64 ;;
  esac
done

export PATH="${HOME:-/tmp}/.local/bin:$PATH"
# Ollama env: applies to any `ollama serve` this script starts and to the `ollama` CLI client.
export OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1
# OLLAMA_MODELS only matters for an Ollama this script starts (and the CLI client); a reused Ollama keeps its own store.
export OLLAMA_MODELS="$DATA_DIR/models" OLLAMA_HOST="127.0.0.1:11434"
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0

log()  { printf '[setup] %s\n' "$*"; }
warn() { printf '[setup] WARNING: %s\n' "$*" >&2; }
FULL_LOG_SHOWN=0
die()  {
  printf '[setup] ERROR: %s\n' "$*" >&2
  printf '[setup] Full log: %s\n' "$LOG_FILE" >&2
  FULL_LOG_SHOWN=1
  exit 1
}
dry()  { printf '  would %s\n' "$*"; }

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

if [ -n "${VIBESCAN_MIN_FREE_GB:-}" ]; then
  if [[ "$VIBESCAN_MIN_FREE_GB" =~ ^[0-9]{1,9}$ ]]; then
    MIN_FREE_GB=$((10#$VIBESCAN_MIN_FREE_GB))
  else
    warn "ignoring VIBESCAN_MIN_FREE_GB='$VIBESCAN_MIN_FREE_GB' (it must be a whole number of GB); using $MIN_FREE_GB"
  fi
fi
dry_cmd() { printf '  would run:'; printf ' %q' "$@"; printf '\n'; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else "$VENV_PY" -X utf8 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

# version_ge A B -> true when dotted version A >= B (bash 3.2 compatible, no sort -V)
version_ge() {
  local a_str="$1" b_str="$2" i x y
  local IFS=.
  local -a a=($a_str) b=($b_str)
  for i in 0 1 2; do
    x="${a[i]:-0}"; y="${b[i]:-0}"
    x="${x//[^0-9]/}"; y="${y//[^0-9]/}"
    if (( ${x:-0} > ${y:-0} )); then return 0; fi
    if (( ${x:-0} < ${y:-0} )); then return 1; fi
  done
  return 0
}

semver_of() { grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$1" | head -n1 || true; }
ollama_reachable() { curl -fsS --max-time 2 "$OLLAMA_URL/api/tags" >/dev/null 2>&1; }
ollama_server_version() {
  local json
  json="$(curl -fsS --max-time 3 "$OLLAMA_URL/api/version" 2>/dev/null || true)"
  semver_of "$json"
}

# marker_models_in_data: true when the Ollama that run.sh starts keeps its models in <data>/models, false when setup
# reused someone else's Ollama (own store). Older markers: no field means data/models, a non-null ollama_models_dir
# means data/models, null means reused.
marker_models_in_data() {
  local flag legacy
  flag="$(sed -nE 's/^ *"ollama_models_in_data": *(true|false).*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  case "$flag" in true) return 0 ;; false) return 1 ;; esac
  legacy="$(sed -nE 's/^ *"ollama_models_dir": *(null).*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  [ -z "$legacy" ]
}

# manifest_path <models dir> <model>: where Ollama keeps a pulled model's manifest,
# <models>/manifests/<host>/<namespace>/<name>/<tag>. "qwen2.5-coder:7b" -> registry.ollama.ai/library/qwen2.5-coder/7b
# (library when there is no namespace, tag latest when there is none).
manifest_path() {
  local dir="$1" name="$2" tag=latest last
  last="${name##*/}"
  case "$last" in
    *:*) tag="${last##*:}"; name="${name%:*}"; [ -n "$tag" ] || tag=latest ;;
  esac
  case "$name" in
    */*/*) ;;
    */*) name="registry.ollama.ai/$name" ;;
    *) name="registry.ollama.ai/library/$name" ;;
  esac
  printf '%s/manifests/%s/%s' "$dir" "$name" "$tag"
}

marker_current() {
  [ -f "$REPO_ROOT/.setup-done" ] || return 1
  [ -x "$VENV_PY" ] || return 1
  [ -f "$DATA_DIR/capabilities.json" ] || return 1
  # On x86_64 Semgrep should have installed; a marker without it means the last run fell back, so probe again.
  case "$(uname -m 2>/dev/null || true)" in
    x86_64|amd64) if grep -Eq '"semgrep": *null' "$REPO_ROOT/.setup-done"; then return 1; fi ;;
  esac
  local want have
  want="$(sha256_file "$BACKEND/uv.lock")"
  have="$(sed -n 's/.*"uv_lock_sha256": *"\([0-9a-f]*\)".*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  [ -n "$have" ] && [ "$have" = "$want" ] || return 1
  # The model the marker names must still be there, otherwise "run setup again" (what run.sh tells the user) would
  # just print "already set up". No model (--skip-model before or now) counts as current.
  #  - An Ollama answers: its /api/tags must list the model.
  #  - Nothing answers (a bundled or own Ollama that only runs under run.sh) and the models are in data/models:
  #    the model's manifest must be on disk.
  #  - Nothing answers and setup had reused someone else's Ollama: its store cannot be checked, counts as current.
  local model tags manifest
  model="$(sed -n 's/^ *"model": *"\([^"]*\)".*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  if [ "$SKIP_MODEL" -eq 0 ] && [ -n "$model" ]; then
    if ollama_reachable; then
      tags="$(curl -fsS --max-time 5 "$OLLAMA_URL/api/tags" 2>/dev/null || true)"
      if [ -n "$tags" ] && ! printf '%s' "$tags" | grep -qF "\"$model\""; then
        log "the model $model is not in the Ollama that is running; running setup again to pull it"
        return 1
      fi
    elif marker_models_in_data; then
      manifest="$(manifest_path "$DATA_DIR/models" "$model")"
      if [ ! -f "$manifest" ]; then
        log "the model $model is missing from $DATA_DIR/models (no manifest at $manifest); running setup again to pull it"
        return 1
      fi
    fi
  fi
  return 0
}

cleanup() {
  local rc=$?
  release_lock
  if [ "$STARTED_OLLAMA" -eq 1 ] && [ -n "$OLLAMA_PID" ]; then
    kill "$OLLAMA_PID" 2>/dev/null || true
  fi
  # Ctrl+C / SIGTERM: not a failure of a step, say how to continue.
  if [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]; then
    printf '[setup] interrupted. Run ./setup.sh again; finished steps are skipped.\n' >&2
    exit "$rc"
  fi
  # Safety net: any abort that did not go through die() (a bare command failing under set -e)
  # still reports the log location and exits 1.
  if [ "$rc" -ne 0 ] && [ "$DRY_RUN" -eq 0 ] && [ "$FULL_LOG_SHOWN" -eq 0 ]; then
    printf '[setup] ERROR: a step failed unexpectedly (exit code %s)\n' "$rc" >&2
    printf '[setup] Full log: %s\n' "$LOG_FILE" >&2
    exit 1
  fi
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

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

# run_step <number> <name> <function>; the function receives "dry" or "real"
run_step() {
  local n="$1" name="$2" fn="$3"
  # Test-only guard: a test that expects setup to stop early must never fall into real installs.
  if [ "$DRY_RUN" -eq 0 ] && [ "$n" -ge 2 ] && [ -n "${VIBESCAN_TEST_FORBID_INSTALL:-}" ]; then
    die "VIBESCAN_TEST_FORBID_INSTALL is set; refusing to run step $n ($name)"
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] step %s: %s\n' "$n" "$name"
    "$fn" dry
  else
    log "step $n: $name"
    "$fn" real
  fi
}

step_preflight() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "check OS: $OS_NAME (macOS needs Homebrew; Linux needs curl)"
    dry "check >= $MIN_FREE_GB GB free disk under $REPO_ROOT and under $DATA_DIR"
    dry "measure total RAM via sysctl -n hw.memsize (macOS) or /proc/meminfo (Linux)"
    dry "create data dir $DATA_DIR"
    return 0
  fi
  case "$OS_NAME" in
    Darwin) command -v brew >/dev/null 2>&1 || die "Homebrew is required on macOS. Install it from https://brew.sh then run ./setup.sh again." ;;
    Linux) : ;;
    *) die "unsupported OS: $OS_NAME (use setup.cmd on Windows)" ;;
  esac
  command -v curl >/dev/null 2>&1 || die "curl is required (macOS ships it; on Linux install it with your package manager)"
  mkdir -p "$DATA_DIR" "$DATA_DIR/logs" "$DATA_DIR/models"
  local free_kb dir
  for dir in "$REPO_ROOT" "$DATA_DIR"; do
    free_kb="$(df -Pk "$dir" | awk 'NR==2 {print $4}')"
    if [ -n "$free_kb" ] && [ "$free_kb" -lt $((MIN_FREE_GB * 1024 * 1024)) ]; then
      die "at least $MIN_FREE_GB GB of free disk space is needed under $dir (found $((free_kb / 1024 / 1024)) GB)"
    fi
  done
  free_kb="$(df -Pk "$REPO_ROOT" | awk 'NR==2 {print $4}')"
  local ram_bytes
  if [ "$OS_NAME" = Darwin ]; then
    ram_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
  else
    ram_bytes="$(awk '/MemTotal/ {print $2 * 1024}' /proc/meminfo 2>/dev/null || echo 0)"
  fi
  log "OS $OS_NAME, RAM $(( ${ram_bytes:-0} / 1024 / 1024 / 1024 )) GiB, free disk $(( ${free_kb:-0} / 1024 / 1024 )) GB"
}

uv_version() { semver_of "$(uv --version 2>/dev/null || true)"; }

step_uv() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "check uv >= $MIN_UV on PATH (including ${HOME:-/tmp}/.local/bin)"
    dry "run if missing or older: curl -LsSf $UV_INSTALL_URL | sh (pinned version $UV_VERSION)"
    return 0
  fi
  local have=""
  if command -v uv >/dev/null 2>&1; then have="$(uv_version)"; fi
  if [ -n "$have" ] && version_ge "$have" "$MIN_UV"; then
    log "uv $have found"
    return 0
  fi
  if [ -n "$have" ]; then warn "uv $have is older than $MIN_UV; installing uv $UV_VERSION"; else log "installing uv $UV_VERSION"; fi
  curl -LsSf "$UV_INSTALL_URL" | sh \
    || die "could not download or install uv; check your internet connection and run ./setup.sh again"
  export PATH="${HOME:-/tmp}/.local/bin:$PATH"
  hash -r
  command -v uv >/dev/null 2>&1 || die "uv is not on PATH after installation; open a new terminal and run ./setup.sh again"
  have="$(uv_version)"
  if [ -z "$have" ] || ! version_ge "$have" "$MIN_UV"; then
    die "uv ${have:-?} is older than the required $MIN_UV after installation; open a new terminal and run ./setup.sh again"
  fi
  log "uv $have ready"
}

step_deps() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "run in $BACKEND: uv sync --frozen --no-dev --extra semgrep"
    dry "on failure retry the same command once (never without the semgrep extra: that would uninstall Semgrep)"
    return 0
  fi
  if (cd "$BACKEND" && uv sync --frozen --no-dev --extra semgrep); then
    log "backend dependencies installed (with the semgrep extra)"
  else
    warn "uv sync failed; retrying the same command once"
    (cd "$BACKEND" && uv sync --frozen --no-dev --extra semgrep) \
      || die "uv sync failed twice. The reason is in setup.log in the repo folder, just above this line. Check your internet connection and disk space, then run ./setup.sh again."
    log "backend dependencies installed (with the semgrep extra, second attempt)"
  fi
  [ -x "$VENV_PY" ] || die "$VENV_PY is missing after uv sync"
  PYTHON_VERSION="$("$VENV_PY" --version 2>&1)"
  log "$PYTHON_VERSION"
}

# write_capabilities <semgrep_ok 0|1> <semgrep_version> <semgrep_reason> <bandit_ok 0|1> <bandit_version>
write_capabilities() {
  "$VENV_PY" -X utf8 -I - "$DATA_DIR/capabilities.json" "$@" <<'PY'
import datetime, json, sys
path, s_ok, s_ver, s_reason, b_ok, b_ver = sys.argv[1:7]
doc = {
    "semgrep": {"available": s_ok == "1", "version": s_ver or None, "reason": s_reason or None},
    "bandit": {"available": b_ok == "1", "version": b_ver or None},
    "written_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
}

step_capabilities() {
  local mode="$1"
  local smoke_dir="$BACKEND/tests/fixtures/smoke"
  # --project-root: the fixture lives under tests/, which Semgrep skips by default relative to the git root.
  local semgrep_cmd=("$VENV_PY" -X utf8 -I -c "$SEMGREP_ENTRY" scan --config "$BACKEND/rules/custom/smoke.yaml" --metrics=off --disable-version-check --no-git-ignore --json --quiet --project-root "$smoke_dir" "$smoke_dir")
  local bandit_cmd=("$VENV_PY" -X utf8 -I -m bandit -r "$smoke_dir" -f json --exit-zero -q)
  if [ "$mode" = dry ]; then
    dry_cmd "${semgrep_cmd[@]}"
    dry_cmd "${bandit_cmd[@]}"
    dry "write $DATA_DIR/capabilities.json"
    return 0
  fi
  local semgrep_ok=0 semgrep_reason="" bandit_ok=0
  SEMGREP_VERSION="$(semver_of "$("$VENV_PY" -X utf8 -I -c "$SEMGREP_ENTRY" --version 2>/dev/null || true)")"
  if [ -n "$SEMGREP_VERSION" ]; then
    if "${semgrep_cmd[@]}" >"$DATA_DIR/logs/semgrep-smoke.json" 2>"$DATA_DIR/logs/semgrep-smoke.err" \
       && grep -q 'vibescan-smoke-eval' "$DATA_DIR/logs/semgrep-smoke.json"; then
      semgrep_ok=1
      log "Semgrep $SEMGREP_VERSION runs"
    else
      semgrep_reason="semgrep $SEMGREP_VERSION is installed but the smoke scan failed (see data/logs/semgrep-smoke.err)"
      warn "Semgrep could not run on this machine; coverage will be reduced."
    fi
  else
    semgrep_reason="not installed (the optional semgrep extra did not resolve on this platform)"
    warn "Semgrep is not installed; Bandit and built-in checks will be used."
  fi
  BANDIT_VERSION="$(semver_of "$("$VENV_PY" -X utf8 -I -m bandit --version 2>/dev/null | head -n1 || true)")"
  [ -n "$BANDIT_VERSION" ] || die "Bandit is missing from backend/.venv; uv sync did not complete"
  if "${bandit_cmd[@]}" >"$DATA_DIR/logs/bandit-smoke.json" 2>/dev/null && grep -q '"B307"' "$DATA_DIR/logs/bandit-smoke.json"; then
    bandit_ok=1
    log "Bandit $BANDIT_VERSION runs"
  else
    die "Bandit $BANDIT_VERSION is installed but could not scan backend/tests/fixtures/smoke"
  fi
  write_capabilities "$semgrep_ok" "$SEMGREP_VERSION" "$semgrep_reason" "$bandit_ok" "$BANDIT_VERSION"
  log "wrote $DATA_DIR/capabilities.json"
}

step_rules() {
  local mode="$1"
  local cmd=("$VENV_PY" -X utf8 -I "$REPO_ROOT/scripts/fetch_rules.py")
  if [ "$mode" = dry ]; then
    dry_cmd "${cmd[@]}"
    dry "treat exit code 2 (network failure) as a warning, not a failure"
    return 0
  fi
  local rc=0
  "${cmd[@]}" || rc=$?
  if [ "$rc" -eq 0 ]; then
    log "Semgrep rule packs vendored under backend/rules/vendor"
  elif [ "$rc" -eq 2 ]; then
    warn "could not download the Semgrep rule packs (network); only custom rules will run until you re-run ./setup.sh"
  else
    warn "fetch_rules.py exited $rc; only custom rules will run until you re-run ./setup.sh"
  fi
}

step_ollama_install() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    if [ "$OS_NAME" = Darwin ]; then
      dry "run if ollama is missing or older than $MIN_OLLAMA: brew install ollama (or brew upgrade ollama)"
    else
      dry "run if ollama is missing or older than $MIN_OLLAMA: curl -fsSL https://ollama.com/install.sh | sh"
    fi
    return 0
  fi
  if ollama_reachable; then
    OLLAMA_REUSED=1
    OLLAMA_VERSION="$(ollama_server_version)"
    log "an Ollama server already answers at $OLLAMA_URL (version ${OLLAMA_VERSION:-unknown}); it will be reused"
    if [ -n "$OLLAMA_VERSION" ] && ! version_ge "$OLLAMA_VERSION" "$MIN_OLLAMA"; then
      warn "the running Ollama $OLLAMA_VERSION is older than $MIN_OLLAMA; structured output may fail. Update it."
    fi
    return 0
  fi
  local have=""
  if command -v ollama >/dev/null 2>&1; then have="$(semver_of "$(ollama --version 2>&1 || true)")"; fi
  if [ -n "$have" ] && version_ge "$have" "$MIN_OLLAMA"; then
    log "ollama $have already installed"
  elif [ "$OS_NAME" = Darwin ]; then
    if [ -n "$have" ]; then
      log "upgrading ollama $have via Homebrew"
      { brew upgrade ollama || brew install ollama; } \
        || die "could not upgrade Ollama with Homebrew; run 'brew upgrade ollama' yourself, then run ./setup.sh again"
    else
      log "installing ollama via Homebrew"
      brew install ollama \
        || die "could not install Ollama with Homebrew; run 'brew install ollama' yourself, then run ./setup.sh again"
    fi
  else
    log "installing ollama via https://ollama.com/install.sh (may ask for sudo)"
    curl -fsSL https://ollama.com/install.sh | sh \
      || die "could not download or install Ollama; check your internet connection and run ./setup.sh again"
  fi
  hash -r
  command -v ollama >/dev/null 2>&1 || die "ollama is not on PATH after installation"
  have="$(semver_of "$(ollama --version 2>&1 || true)")"
  if [ -n "$have" ] && ! version_ge "$have" "$MIN_OLLAMA"; then
    die "ollama $have is older than the required $MIN_OLLAMA"
  fi
  OLLAMA_VERSION="$have"
  log "ollama $have ready"
}

step_ollama_start() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "reuse Ollama if GET $OLLAMA_URL/api/tags answers"
    dry "else run: OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=$DATA_DIR/models ollama serve (log $DATA_DIR/logs/ollama.log), wait <= 30 s"
    return 0
  fi
  if ollama_reachable; then
    OLLAMA_REUSED=1
    log "reusing the running Ollama at $OLLAMA_URL"
    return 0
  fi
  mkdir -p "$DATA_DIR/models" "$DATA_DIR/logs"
  log "starting ollama serve (models stored in $DATA_DIR/models)"
  nohup ollama serve >"$DATA_DIR/logs/ollama.log" 2>&1 &
  OLLAMA_PID=$!
  STARTED_OLLAMA=1
  OLLAMA_REUSED=0
  OLLAMA_MODELS_IN_DATA=1  # run.sh resolves <data>/models itself, so the folder can move
  local i
  for i in $(seq 1 30); do
    if ollama_reachable; then
      OLLAMA_VERSION="$(ollama_server_version)"
      log "Ollama ${OLLAMA_VERSION:-?} is up (pid $OLLAMA_PID)"
      return 0
    fi
    sleep 1
  done
  die "Ollama did not answer within 30 s; see $DATA_DIR/logs/ollama.log"
}

step_model() {
  local mode="$1"
  local pull_cmd=("$VENV_PY" -X utf8 -I "$REPO_ROOT/scripts/pull_model.py" --url "$OLLAMA_URL")
  if [ "$mode" = dry ]; then
    if [ "$SKIP_MODEL" -eq 1 ]; then dry "skip (--skip-model)"; return 0; fi
    dry_cmd "${pull_cmd[@]}"
    dry_cmd "$VENV_PY" -X utf8 -I "$REPO_ROOT/scripts/calibrate.py" --url "$OLLAMA_URL" --model "<MODEL printed by pull_model.py>" --data-dir "$DATA_DIR"
    dry "run: ollama stop <MODEL>"
    return 0
  fi
  if [ "$SKIP_MODEL" -eq 1 ]; then log "skipping the model pull (--skip-model)"; return 0; fi
  local pull_out="$DATA_DIR/logs/pull_model.out"
  "${pull_cmd[@]}" | tee "$pull_out" || die "model pull failed (see above); check disk space and internet, then run ./setup.sh again"
  MODEL_TAG="$(sed -n 's/^MODEL=//p' "$pull_out" | tail -n1)"
  [ -n "$MODEL_TAG" ] || die "pull_model.py did not report MODEL=<tag>"
  "$VENV_PY" -X utf8 -I "$REPO_ROOT/scripts/calibrate.py" --url "$OLLAMA_URL" --model "$MODEL_TAG" --data-dir "$DATA_DIR" \
    || die "model calibration failed (see above)"
  ollama stop "$MODEL_TAG" >/dev/null 2>&1 || true
  log "model $MODEL_TAG pulled and calibrated"
}

step_smoke() {
  local mode="$1"
  local cmd=("$VENV_PY" -X utf8 -I "$REPO_ROOT/scripts/smoke_test.py")
  if [ "$mode" = dry ]; then
    dry_cmd "${cmd[@]}"
    dry "stop with an error unless it prints SMOKE OK"
    return 0
  fi
  "${cmd[@]}" || die "the end-to-end smoke test failed; VibeScan is not ready. See the output above."
}

step_marker() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "write $REPO_ROOT/.setup-done with uv_lock_sha256, python, bandit, semgrep, ollama, ollama_reused, ollama_models_in_data, model, completed_at"
    return 0
  fi
  "$VENV_PY" -X utf8 -I - "$REPO_ROOT/.setup-done" "$(sha256_file "$BACKEND/uv.lock")" "$PYTHON_VERSION" "$BANDIT_VERSION" "$SEMGREP_VERSION" "$OLLAMA_VERSION" "$MODEL_TAG" "$OLLAMA_REUSED" "$OLLAMA_MODELS_IN_DATA" <<'PY'
import datetime, json, sys
path, lock, py, bandit, semgrep, ollama, model, reused, models_in_data = sys.argv[1:10]
doc = {
    "uv_lock_sha256": lock, "python": py or None, "bandit": bandit or None, "semgrep": semgrep or None,
    "ollama": ollama or None, "ollama_reused": reused == "1", "ollama_models_in_data": models_in_data == "1",
    "model": model or None,
    "completed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
  log "wrote $REPO_ROOT/.setup-done"
}

main() {
  local model_step_name="pull and calibrate the model"
  if [ "$SKIP_MODEL" -eq 1 ]; then model_step_name="$model_step_name (skipped: --skip-model)"; fi
  if [ "$DRY_RUN" -eq 0 ]; then
    exec > >(tee -a "$LOG_FILE") 2>&1
    log "=== setup.sh started $(date -u +%Y-%m-%dT%H:%M:%SZ) (force=$FORCE skip_model=$SKIP_MODEL) ==="
    if [ "$FORCE" -eq 0 ] && marker_current; then
      log "already set up (.setup-done matches backend/uv.lock). Run ./run.sh, or ./setup.sh --force to redo everything."
      return 0
    fi
    local lock rest held_pid
    lock="$(lock_status)"
    case "$lock" in
      held*)
        rest="${lock#held }"; held_pid="${rest%% *}"
        if [ "${rest#* }" = setup ]; then
          die "another setup is already running (pid $held_pid). Wait for it to finish, or close its terminal, then run ./setup.sh again. If no setup is running, delete $LOCK_FILE."
        fi
        die "VibeScan is running (pid $held_pid). Close VibeScan first (the ./run.sh terminal), then run ./setup.sh again. If VibeScan is not running, delete $LOCK_FILE."
        ;;
      stale*) log "stale run.lock (${lock#stale }); reclaiming it" ;;
    esac
    # Hold the lock while setup runs so ./run.sh refuses to start half-way through an install.
    write_lock setup
  fi
  run_step 1 "preflight (OS, package manager, curl, disk, RAM, data dir)" step_preflight
  run_step 2 "install uv" step_uv
  run_step 3 "install Python 3.13 and backend dependencies" step_deps
  run_step 4 "capability smoke scans (Semgrep, Bandit) -> data/capabilities.json" step_capabilities
  run_step 5 "fetch Semgrep rule packs (non-fatal)" step_rules
  run_step 6 "install Ollama" step_ollama_install
  run_step 7 "start or reuse Ollama" step_ollama_start
  run_step 8 "$model_step_name" step_model
  run_step 9 "end-to-end smoke test (scripts/smoke_test.py)" step_smoke
  run_step 10 "write .setup-done" step_marker
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] nothing was executed or written\n'
  else
    log "Setup complete. Start VibeScan with ./run.sh"
  fi
}

main "$@"
