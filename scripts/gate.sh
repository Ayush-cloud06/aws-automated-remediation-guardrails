#!/usr/bin/env bash
# Plan-time policy gate.
#   gate.sh <terraform-dir> <output-dir>
# Plans the directory offline, then evaluates the plan with the Cloud Policy Engine
# at the commit pinned in policy-gate/policy.lock, using this repo's exceptions.
# Exit codes follow the engine: 0 pass, 1 fail, 2 warn, 3 tool or input error.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TF_DIR="$(cd "$1" && pwd)"
OUT="$(mkdir -p "$2" && cd "$2" && pwd)"
TERRAFORM="${TERRAFORM:-terraform}"
OPA="${OPA:-opa}"
ENGINE_DIR="${ENGINE_DIR:-$ROOT/.policy-engine}"
export CHECKPOINT_DISABLE=1

# shellcheck disable=SC1091
source "$ROOT/policy-gate/policy.lock"

fetch_engine() {
  if [[ ! -e "$ENGINE_DIR" && ! -L "$ENGINE_DIR" ]]; then
    mkdir -- "$ENGINE_DIR" || return 1
    git init -q "$ENGINE_DIR" || return 1
    git -C "$ENGINE_DIR" fetch -q --depth 1 "$ENGINE_REPO" "$ENGINE_COMMIT" || return 1
    git -C "$ENGINE_DIR" checkout -q FETCH_HEAD || return 1
  fi

  # ENGINE_DIR can point to a developer's checkout. Never reset or delete it.
  if [[ ! -e "$ENGINE_DIR/.git" || "$(git -C "$ENGINE_DIR" rev-parse HEAD 2>/dev/null)" != "$ENGINE_COMMIT" ]]; then
    echo "Expected a policy checkout at $ENGINE_COMMIT. Refusing to replace $ENGINE_DIR" >&2
    return 1
  fi
  local changes
  changes="$(git -C "$ENGINE_DIR" status --porcelain)" || return 1
  if [[ -n "$changes" ]]; then
    echo "Policy checkout has local changes. Refusing to use $ENGINE_DIR" >&2
    return 1
  fi
}

plan() {
  local init_args=(-input=false)
  [[ -n "${TF_PLUGIN_DIR:-}" ]] && init_args+=("-plugin-dir=$TF_PLUGIN_DIR")
  local plan_args=(-input=false -refresh=false -lock=false -out="$OUT/tfplan")
  [[ -f "$TF_DIR/ci.tfvars" ]] && plan_args+=("-var-file=ci.tfvars")
  "$TERRAFORM" -chdir="$TF_DIR" init "${init_args[@]}" >/dev/null || return 1
  "$TERRAFORM" -chdir="$TF_DIR" plan "${plan_args[@]}" >/dev/null || return 1
  "$TERRAFORM" -chdir="$TF_DIR" show -json "$OUT/tfplan" >"$OUT/plan.json"
}

fetch_engine || { echo "error: could not fetch the policy engine" >&2; exit 3; }
plan || { echo "error: terraform plan failed for $TF_DIR" >&2; exit 3; }

code=0
python3 "$ENGINE_DIR/scripts/evaluate.py" "$OUT/plan.json" \
  --out "$OUT" --opa "$OPA" --exceptions "$ROOT/policy-gate/exceptions" || code=$?
# Kept out of report.md: the manifest already holds that file's SHA-256.
echo "$ENGINE_COMMIT" >"$OUT/engine-commit.txt"
exit "$code"
