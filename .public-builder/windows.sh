#!/usr/bin/env bash
# Runs the same checks as linux.sh on Windows in Git Bash because key sealing uses a different system service there.
# Delegates directly to linux.sh so formatting, lints, tests, and docs stay identical across both platforms.
exec bash "$(dirname "$0")/linux.sh"
