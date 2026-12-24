"""Intentionally vulnerable one-file target for the setup capability smoke scans.

Semgrep (backend/rules/custom/smoke.yaml) must report the eval() call.
Bandit must report B307 (eval) and B105 (hardcoded password string).
This file is never imported, executed or installed by VibeScan.
"""

DB_PASSWORD = "hunter2-super-secret"  # Bandit B105 hardcoded_password_string


def run_user_expression() -> object:
    return eval(input("expr> "))  # Semgrep vibescan-smoke-eval + Bandit B307


if __name__ == "__main__":
    run_user_expression()
