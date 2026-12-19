#!/bin/sh
# User-local installation only. No Homebrew, Docker, daemon, global policy,
# OpenCode or GUI mutation is performed here.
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
    echo "Creating user-local virtual environment with $PYTHON_BIN"
    "$PYTHON_BIN" -m venv "$ROOT/.venv"
fi

"$ROOT/.venv/bin/python" -m pip install --upgrade pip >/dev/null
"$ROOT/.venv/bin/python" -m pip install -r "$ROOT/requirements.lock"

cat > "$ROOT/.venv/bin/ai-workspace" <<EOF
#!/bin/sh
exec "$ROOT/.venv/bin/python" "$ROOT/scripts/workspace.py" "\$@"
EOF
chmod 755 "$ROOT/.venv/bin/ai-workspace"

cat <<EOF

Installed the ai-workspace automation in .venv.

No native tool, daemon, global policy, credential or sandbox was changed.

Command:
  export PATH="$ROOT/.venv/bin:\$PATH"
  cd /path/to/your/project
  ai-workspace init       # scaffold project-owned .sandbox configuration
  ai-workspace plan       # review the provisioning plan
  ai-workspace provision  # after reviewing the plan and confirming

Host baseline and examples from the tool repository:
  make discover     # read-only capability evidence
  make plan         # review global settings and assertions
  make apply        # only after reviewing the plan and approving changes
  make test         # offline unit/integration suite

See docs/installation.md for native sbx installation and live commissioning.
EOF
