#!/bin/sh
# Development bootstrap for this repository. Public installs use:
#   uv tool install sandboxspec   or   pipx install sandboxspec
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

choose_python() {
    for candidate in python3.13 python3.12 python3; do
        if command -v "$candidate" >/dev/null 2>&1; then
            version=$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
            major=${version%%.*}
            minor=${version#*.}
            if [ "$major" -eq 3 ] && [ "$minor" -ge 12 ]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
    done
    return 1
}

PYTHON_BIN=$(choose_python) || {
    echo "error: Python 3.12 or newer is required" >&2
    exit 2
}

if [ ! -x "$ROOT/.venv/bin/python" ]; then
    echo "Creating local development virtual environment with $PYTHON_BIN"
    "$PYTHON_BIN" -m venv "$ROOT/.venv"
fi

"$ROOT/.venv/bin/python" -m pip install --upgrade pip >/dev/null
"$ROOT/.venv/bin/python" -m pip install -r "$ROOT/requirements.lock"
"$ROOT/.venv/bin/python" -m pip install --no-deps -e "$ROOT"

cat <<'EOF'

Installed sandboxspec in editable mode in .venv.

Public users do not need this repository checkout:
  uv tool install sandboxspec
  # or
  pipx install sandboxspec

Development commands:
  export PATH="$PWD/.venv/bin:$PATH"
  sandboxspec --help
  make test
  make lint

No native tool, daemon, global policy, credential or sandbox was changed.
See docs/installation.md for native sbx installation and live commissioning.
EOF
