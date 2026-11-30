#!/bin/sh
# Vibe Code Arcade guardrail hook launcher for Google Antigravity.
# Finds a real Python 3 interpreter without triggering macOS's Xcode CLT popup,
# and fails closed (force_ask) if Python 3 is unavailable.

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GUARDRAIL_PY="$SCRIPT_DIR/guardrail.py"

find_python3() {
  # Prefer non-stub python3 locations first (Homebrew, pyenv, Linux, etc.)
  for candidate in \
    "$(command -v python3 2>/dev/null)" \
    /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 \
    /usr/bin/python3
  do
    [ -n "$candidate" ] && [ -x "$candidate" ] || continue
    # On macOS, /usr/bin/python3 triggers an interactive Xcode CLT install popup
    # when developer tools are not installed. Skip it unless CLT is present.
    if [ "$candidate" = "/usr/bin/python3" ] && [ "$(uname -s)" = "Darwin" ]; then
      if ! xcode-select -p >/dev/null 2>&1; then
        continue
      fi
    fi
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

PYTHON_BIN=$(find_python3)
if [ -n "$PYTHON_BIN" ]; then
  exec "$PYTHON_BIN" "$GUARDRAIL_PY"
fi

# Fail closed: require explicit parent approval if the guardrail script cannot run.
printf '%s\n' '{"decision":"force_ask","reason":"🔑 Ask a parent. Vibe Code Arcade could not run its local safety check (Python 3 was not found)."}'
