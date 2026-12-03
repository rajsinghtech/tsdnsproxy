#!/usr/bin/env bash
# Fails when a commit in the given range has an author or committer email
# that is not a GitHub noreply address. Bot accounts such as renovate[bot],
# dependabot[bot], and github-actions[bot] use noreply addresses too.
set -euo pipefail
range=${1:?usage: check-commit-emails.sh BASE..HEAD}
bad=0
while IFS=$'\t' read -r sha author committer; do
  for email in "$author" "$committer"; do
    case "$email" in
      *@users.noreply.github.com | noreply@github.com) ;;
      *)
        echo "::error::commit $sha uses $email; commit with a GitHub noreply address"
        bad=1
        ;;
    esac
  done
done < <(git log --format='%H%x09%ae%x09%ce' "$range")
exit "$bad"
