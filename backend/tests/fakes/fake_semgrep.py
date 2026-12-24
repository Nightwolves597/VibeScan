"""Stand-in for Semgrep in unit tests. Stdlib only; run as `python -I fake_semgrep.py ...`.

It parses the argv the real runner builds, records it to `<cwd>/fake_semgrep_argv.json`, then
behaves as the JSON scenario given by `--fake-scenario` says (see the scenario keys below).

Scenario keys: sleep_s, hog_mib (allocate and hold), stderr, fail_unless_j1 (exit 2 unless `-j 1`),
exit, write ("json" | "invalid" | "none"), write_first (write the JSON before sleeping), results,
errors, scanned, generate {"count", "files"}. In string values `{src}` is the scan target and
`{prefix}` the dotted directory of the first `--config`.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

SEVERITIES = ("ERROR", "WARNING", "INFO")


def parse_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--fake-scenario", required=True)
    p.add_argument("--config", action="append", default=[])
    p.add_argument("--project-root", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--json", action="store_true", required=True)
    p.add_argument("-j", type=int, required=True)
    for flag in ("--max-memory", "--timeout", "--timeout-threshold", "--max-target-bytes"):
        p.add_argument(flag)
    for flag in (
        "--metrics",
        "--disable-version-check",
        "--oss-only",
        "--no-secrets-validation",
        "--no-git-ignore",
        "--disable-nosem",
        "--quiet",
    ):
        p.add_argument(flag, nargs="?", const="1")
    p.add_argument("command", choices=["scan"])
    p.add_argument("target")
    return p.parse_known_args(argv)


def dotted_dir(config: str) -> str:
    directory = Path(config).parent
    skip = (directory.anchor, "/", "\\")
    return ".".join(part for part in directory.parts if part not in skip)


def subst(value, src: str, prefix: str):
    if isinstance(value, str):
        return value.replace("{src}", src).replace("{prefix}", prefix)
    if isinstance(value, list):
        return [subst(v, src, prefix) for v in value]
    if isinstance(value, dict):
        return {k: subst(v, src, prefix) for k, v in value.items()}
    return value


def result_json(raw: dict) -> dict:
    extra = {
        "severity": raw.get("severity", "WARNING"),
        "message": raw.get("message", ""),
        "metadata": raw.get("metadata", {}),
    }
    for key in ("lines", "fingerprint"):
        if key in raw:
            extra[key] = raw[key]
    return {
        "check_id": raw["check_id"],
        "path": raw["path"],
        "start": {"line": raw["start"]["line"], "col": raw["start"].get("col", 1), "offset": 0},
        "end": {"line": raw["end"]["line"], "col": raw["end"].get("col", 1), "offset": 0},
        "extra": extra,
    }


def generated(spec: dict, src: str, prefix: str) -> list[dict]:
    out = []
    for n in range(spec["count"]):
        out.append(
            {
                "check_id": f"{prefix}.vibescan-test-innerhtml",
                "path": f"{src}/f{n % spec['files']}.js",
                "start": {"line": n // spec["files"] + 1, "col": 1},
                "end": {"line": n // spec["files"] + 1, "col": 10},
                "severity": SEVERITIES[n % len(SEVERITIES)],
                "message": "innerHTML assignment",
                "metadata": {"category": "security", "cwe": ["CWE-79: XSS"]},
            }
        )
    return out


def main() -> int:
    args, _unknown = parse_args(sys.argv[1:])
    Path("fake_semgrep_argv.json").write_text(
        json.dumps({"argv": sys.argv[1:], "https_proxy": os.environ.get("HTTPS_PROXY")}),
        encoding="utf-8",
    )
    scenario = json.loads(Path(args.fake_scenario).read_text(encoding="utf-8"))
    src = args.target
    prefix = dotted_dir(args.config[0]) if args.config else ""
    scenario = subst(scenario, src, prefix)

    results = scenario.get("results", [])
    if "generate" in scenario:
        results = generated(scenario["generate"], src, prefix)
    document = {
        "version": "1.181.0",
        "results": [result_json(r) for r in results],
        "errors": scenario.get("errors", []),
        "paths": {"scanned": scenario.get("scanned", [])},
    }
    mode = scenario.get("write", "json")

    def write_output() -> None:
        out = Path(args.output)
        if mode == "json":
            out.write_text(json.dumps(document), encoding="utf-8")
        elif mode == "invalid":
            out.write_text("{not json", encoding="utf-8")

    if scenario.get("fail_unless_j1") and args.j != 1:
        print("fake semgrep: parallel jobs failed", file=sys.stderr)
        return 2
    if scenario.get("write_first"):
        write_output()
    held = None
    if scenario.get("hog_mib"):
        held = bytearray(int(scenario["hog_mib"]) * 1024 * 1024)
        for i in range(0, len(held), 4096):
            held[i] = 1
    if scenario.get("sleep_s"):
        time.sleep(float(scenario["sleep_s"]))
    if scenario.get("stderr"):
        print(scenario["stderr"], file=sys.stderr)
    if not scenario.get("write_first"):
        write_output()
    del held
    code = int(scenario.get("exit", 0))
    if code > 255:
        # Windows keeps 32 bits: os._exit takes a C int, so pass the signed form
        # (-1073741819 is reported to Popen as the unsigned 3221225477).
        # POSIX exit statuses are 8 bits.
        if sys.platform == "win32":
            os._exit(code - 2**32 if code >= 2**31 else code)
        os._exit(code & 0xFF)
    return code


if __name__ == "__main__":
    sys.exit(main())
