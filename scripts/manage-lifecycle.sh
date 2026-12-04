#!/usr/bin/env bash
# ==============================================================================
# DCS-MCP Gateway — FinOps Parking & Safe Reverse-Teardown Controller
# ==============================================================================
set -Eeuo pipefail
trap 'echo "[ERROR] Lifecycle failed at line ${LINENO}." >&2' ERR

ACTION="${1:-}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -z "${TF_STATE_STORAGE_ACCOUNT:-}" || -z "${ARM_SUBSCRIPTION_ID:-}" ]]; then
  echo "[ERROR] Run via './dcsmcp-ctl.sh park|resume|destroy' or export TF_STATE_STORAGE_ACCOUNT and ARM_SUBSCRIPTION_ID." >&2
  exit 1
fi

ALERT_EMAIL="${DCSMCP_ALERT_EMAIL:-secops-alerts@example.com}"

run_tf() {
  local stack_dir="$1"
  local tf_cmd="$2"
  shift 2
  echo "[STACK] ${stack_dir} -> terraform ${tf_cmd}"
  (
    cd "${REPO_ROOT}/${stack_dir}"
    local lock_flag=()
    [[ -f ".terraform.lock.hcl" ]] && lock_flag=("-lockfile=readonly")
    terraform init -input=false "${lock_flag[@]}" -backend-config="storage_account_name=${TF_STATE_STORAGE_ACCOUNT}" >/dev/null
    terraform "${tf_cmd}" -input=false "$@"
  )
}

case "$ACTION" in
  park)
    run_tf "stacks/02-gateway-workload" "destroy" -auto-approve \
      -var="tfstate_storage_account=${TF_STATE_STORAGE_ACCOUNT}"
    echo "[SUCCESS] Parked. Stack 01 foundation (Log Analytics / Key Vault / CAE) remains at <\$1/mo."
    ;;
  resume)
    run_tf "stacks/02-gateway-workload" "apply" -auto-approve \
      -var="tfstate_storage_account=${TF_STATE_STORAGE_ACCOUNT}"
    echo "[SUCCESS] DCS-MCP Gateway Container App resumed."
    ;;
  destroy-all)
    read -r -p "Type 'DESTROY-DCSMCP' to confirm full teardown (02 -> 01): " CONFIRM
    [[ "$CONFIRM" == "DESTROY-DCSMCP" ]] || { echo "Aborted."; exit 0; }
    run_tf "stacks/02-gateway-workload" "destroy" -auto-approve \
      -var="tfstate_storage_account=${TF_STATE_STORAGE_ACCOUNT}"
    run_tf "stacks/01-gateway-foundation" "destroy" -auto-approve \
      -var="alert_email=${ALERT_EMAIL}"
    echo "[SUCCESS] All DCS-MCP Gateway stacks destroyed cleanly."
    ;;
  *)
    echo "Usage: $0 {park|resume|destroy-all}"
    exit 1
    ;;
esac
