#!/usr/bin/env bash
# Run all repository quality gates with the project's local .venv tooling.
set -uo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

VENV="$ROOT/.venv/bin"

usage() {
    cat <<'EOF'
Usage: ./check.sh [--fix]

Runs every quality gate from the repository root:
  ruff format --check ., ruff check ., ty check src, lint-imports,
  complexipy (snapshot mode) and pytest -q.

Options:
  --fix       Format with ruff and apply safe Ruff autofixes before checking.
  -h, --help  Show this help.
EOF
}

fix=0
for arg in "$@"; do
    case "$arg" in
        --fix)
            fix=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

missing=0
for tool in ruff ty lint-imports complexipy python; do
    if [ ! -x "$VENV/$tool" ]; then
        printf 'error: missing %s; run ./install.sh first\n' "$VENV/$tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 2
fi

failed_count=0
failed_names=""

record_failure() {
    failed_count=$((failed_count + 1))
    if [ -z "$failed_names" ]; then
        failed_names=$1
    else
        failed_names="$failed_names, $1"
    fi
}

run_gate() {
    name=$1
    shift
    printf '\n==> %s\n' "$name"
    if "$@"; then
        printf 'PASS: %s\n' "$name"
    else
        status=$?
        printf 'FAIL: %s (exit %d)\n' "$name" "$status" >&2
        record_failure "$name"
    fi
}

if [ "$fix" -eq 1 ]; then
    printf '==> Applying safe autofixes\n'
    if "$VENV/ruff" check --fix .; then
        printf 'PASS: ruff check --fix\n'
    else
        status=$?
        printf 'FAIL: ruff check --fix (exit %d)\n' "$status" >&2
        record_failure "ruff check --fix"
    fi
    if "$VENV/ruff" format .; then
        printf 'PASS: ruff format\n'
    else
        status=$?
        printf 'FAIL: ruff format (exit %d)\n' "$status" >&2
        record_failure "ruff format"
    fi
fi

run_gate "ruff format --check" "$VENV/ruff" format --check .
run_gate "ruff check" "$VENV/ruff" check .
run_gate "ty check" "$VENV/ty" check src
run_gate "lint-imports" "$VENV/lint-imports"
run_gate "complexipy" "$VENV/complexipy"
run_gate "pytest" "$VENV/python" -m pytest -q

printf '\n'
if [ "$failed_count" -ne 0 ]; then
    printf 'FAILED: %s\n' "$failed_names" >&2
    exit 1
fi
printf 'All gates passed.\n'
