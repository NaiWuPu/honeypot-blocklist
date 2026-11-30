#!/usr/bin/env bash
# 重新生成并推送到 GitHub
set -euo pipefail
cd "$(dirname "$0")"
python3 build.py
git add dist
if ! git diff --cached --quiet; then
  git commit -m "chore: refresh blocklist $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  git push
else
  echo "no changes"
fi
