#!/usr/bin/env bash
# Run one scanner on the PR head and on its base, then let evaluate.py decide
# what blocks. Called by gate.yml as:  run.sh <gitleaks|semgrep|osv|trivy>
#
# Needs: GUARDRAILS (this repo's checkout), CATALOG (catalog.yaml from main),
#        the *_IMAGE variables from gate.yml, BASE_SHA/HEAD_SHA on pull requests.
set -euo pipefail

tool="$1"
out="$RUNNER_TEMP/scan"
findings="$RUNNER_TEMP/findings"
mkdir -p "$out" "$findings"
chmod 777 "$out"   # scanner containers may not run as the runner user
repo="${GITHUB_REPOSITORY#*/}"

# The base to compare with is the merge-base, so commits that landed on the
# base branch after this PR was opened are not counted as the PR's own.
base_dir=""
if [ -n "${BASE_SHA:-}" ]; then
  merge_base="$(git merge-base "$BASE_SHA" "$HEAD_SHA" || echo "$BASE_SHA")"
  base_dir="$RUNNER_TEMP/base"
  rm -rf "$base_dir" && mkdir -p "$base_dir"
  # A plain export (no .git) of exactly the tracked files at the base commit.
  git archive "$merge_base" | tar -x -C "$base_dir"
  echo "Comparing against merge-base ${merge_base:0:12}"
fi

scan() { # scan <dir> <label>  ->  $out/<tool>-<label>.json
  local dir="$1" label="$2" file="$out/$tool-$2.json" rc
  case "$tool" in
    gitleaks)
      # Secrets: only the commits this PR adds (push: the last 50 commits).
      local log_opts="-n 50"
      [ -n "${BASE_SHA:-}" ] && log_opts="${BASE_SHA}..${HEAD_SHA}"
      docker run --rm -v "$dir:/repo" -v "$out:/out" -w /repo "$GITLEAKS_IMAGE" \
        git /repo --log-opts="$log_opts" --redact --no-banner --exit-code 0 \
        --report-format json --report-path "/out/$tool-$label.json"
      ;;
    semgrep)
      local sarif=()
      [ "$label" = head ] && sarif=(--sarif-output=/out/semgrep.sarif)
      set +e
      docker run --rm -v "$dir:/src" -v "$out:/out" -w /src -e SEMGREP_RULES "$SEMGREP_IMAGE" \
        semgrep scan --metrics=off --json-output="/out/$tool-$label.json" "${sarif[@]}" --quiet
      rc=$?
      set -e
      # Without --error, 0 means "ran"; anything else is a scanner failure (fail closed).
      [ "$rc" -eq 0 ] || { echo "::error::semgrep failed on $label (exit $rc)"; exit "$rc"; }
      ;;
    osv)
      set +e
      docker run --rm -v "$dir:/src" -w /src "$OSV_IMAGE" \
        scan source --recursive --format json /src > "$file"
      rc=$?
      set -e
      # 0 = clean, 1 = vulnerabilities found, 128 = no manifests found.
      case "$rc" in
        0|1) ;;
        128) echo '{"results":[]}' > "$file" ;;
        *) echo "::error::osv-scanner failed on $label (exit $rc)"; exit "$rc" ;;
      esac
      ;;
    trivy)
      docker run --rm -v "$dir:/src" -v "$out:/out" -w /src "$TRIVY_IMAGE" \
        config --quiet --severity "$SEVERITY" --format json --exit-code 0 \
        --output "/out/$tool-$label.json" /src
      ;;
    *) echo "unknown tool $tool"; exit 2 ;;
  esac
}

scan "$PWD" head
args=(--tool "$tool" --head "$out/$tool-head.json" --head-src "$PWD"
      --catalog "$CATALOG" --repo "$repo" --out "$findings/$tool.json")

if [ -n "$base_dir" ]; then
  if [ "$tool" = gitleaks ]; then
    # Gitleaks already scanned only the PR's commits: everything it found is new.
    echo '[]' > "$out/$tool-base.json"
  else
    scan "$base_dir" base
  fi
  args+=(--base "$out/$tool-base.json" --base-src "$base_dir")
fi
[ "${BLOCK_ON_PUSH:-false}" = true ] && args+=(--block-without-base)
[ "${BLOCK_UNFIXED:-false}" = true ] && args+=(--block-unfixed)

set +e
python3 "$GUARDRAILS/gate/evaluate.py" "${args[@]}"
rc=$?
set -e
exit "$rc"
