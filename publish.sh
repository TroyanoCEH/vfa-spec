#!/usr/bin/env bash
# Publishes this folder to https://github.com/TroyanoCEH/vfa-spec
set -euo pipefail
cd "$(dirname "$0")"

REMOTE="https://github.com/TroyanoCEH/vfa-spec.git"

echo "==> Running the test suite before publishing"
if ! ./tests/run.sh; then
    echo "!! Suite failed. Nothing was pushed."
    exit 1
fi

echo
echo "==> Preparing the commit"
rm -f publish.sh.bak
git init -q -b main 2>/dev/null || git checkout -q -B main

if ! git config user.email >/dev/null; then
    echo "!! git has no user.email configured. Set it first, for example:"
    echo "     git config --global user.email \"you@example.com\""
    echo "     git config --global user.name  \"Your Name\""
    exit 1
fi

git add -A
if git diff --cached --quiet && git rev-parse HEAD >/dev/null 2>&1; then
    echo "   (nothing new to commit)"
else
    git commit -q -F COMMIT_MSG.txt
fi

echo "==> Pushing to $REMOTE"
git remote remove origin 2>/dev/null || true
git remote add origin "$REMOTE"
git push -u origin main

echo
echo "Done: https://github.com/TroyanoCEH/vfa-spec"
