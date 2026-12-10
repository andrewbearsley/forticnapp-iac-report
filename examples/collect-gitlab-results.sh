#!/bin/sh
# Download iac-result.json from the iac_report jobs on one branch of a GitLab
# project, one file per job, ready for a period report.
#
# Usage:
#   GITLAB_TOKEN=<token with read_api> sh collect-gitlab-results.sh <group/project> [branch] [out-dir]
#
# Needs curl and jq. Set GITLAB_URL for a self-managed GitLab.
# Job artifacts expire after the job's expire_in. Run this before they do.
set -eu

project=${1:?usage: collect-gitlab-results.sh <group/project> [branch] [out-dir]}
branch=${2:-main}
out=${3:-evidence}
job=${JOB_NAME:-iac_report}
api=${GITLAB_URL:-https://gitlab.com}/api/v4/projects/$(printf '%s' "$project" | jq -sRr @uri)

mkdir -p "$out"
page=1
while :; do
  jobs=$(curl -fsS -H "Authorization: Bearer $GITLAB_TOKEN" \
    "$api/jobs?scope[]=success&scope[]=failed&per_page=100&page=$page")
  [ "$(printf '%s' "$jobs" | jq length)" -gt 0 ] || break
  for id in $(printf '%s' "$jobs" | jq -r --arg b "$branch" --arg j "$job" \
      '.[] | select(.ref == $b and .name == $j) | .id'); do
    [ -s "$out/$id.json" ] && continue
    curl -fs -H "Authorization: Bearer $GITLAB_TOKEN" \
      "$api/jobs/$id/artifacts/iac-result.json" -o "$out/$id.json" ||
      { rm -f "$out/$id.json"; echo "job $id: no result file" >&2; }
  done
  page=$((page + 1))
done
echo "$(ls "$out" | wc -l | tr -d ' ') result files in $out"
