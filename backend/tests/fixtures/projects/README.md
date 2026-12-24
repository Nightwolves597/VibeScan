# Fixture projects

Every directory here is an **intentionally vulnerable** or deliberately clean sample project used by the
test-suite and by `scripts/smoke_test.py`. They are data for the scanners: never run them, never install
their requirements, never import them. `flask-vibe` must produce findings in at least the categories
injection, exposure, protocols and payload_svg; `clean-control` must produce zero CRITICAL/HIGH findings.
