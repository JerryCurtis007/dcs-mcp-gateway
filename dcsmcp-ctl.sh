#!/usr/bin/env bash
# ==============================================================================
# DCS-MCP Gateway (v0.3.0) — Unified WSL2 CLI Orchestrator (dcsmcp-ctl.sh)
# Mirrors cloudsecops-command & mfg-integration-hub CLI standards.
# ==============================================================================
set -Eeuo pipefail
trap 'echo "[ERROR] dcsmcp-ctl.sh failed at line ${LINENO}." >&2' ERR

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DCS_ROOT="${DCS_ROOT:-${SCRIPT_DIR}}"
VENV_PY="${HOME}/.venvs/dcsmcp/bin/python3"
PYTHON_BIN="$( [[ -x "${VENV_PY}" ]] && echo "${VENV_PY}" || echo "python3" )"

usage() {
  cat <<'EOF'
DCS-MCP Gateway v0.3.0 CLI Orchestrator (dcsmcp-ctl.sh)

Usage:
  ./dcsmcp-ctl.sh setup-wsl [--skip-docker]    # Bootstrap WSL2 toolchain
  ./dcsmcp-ctl.sh doctor                       # Verify local WSL2 tools & Python venv
  ./dcsmcp-ctl.sh test-oracle                  # Run $0 pytest + 4,096-check Policy Oracle + Mutation Test
  ./dcsmcp-ctl.sh audit-cbom                   # Run $0 CycloneDX 1.6 CBOM, ITSM.40.001 & PQC MTU benchmark
  ./dcsmcp-ctl.sh test-redteam                 # Run Promptfoo OWASP LLM01/02/06 CI eval (requires npx)
  ./dcsmcp-ctl.sh validate                     # Offline terraform fmt -check + validate + Bandit + Checkov
  ./dcsmcp-ctl.sh preflight                    # Verify Azure login & remote state env
  ./dcsmcp-ctl.sh bootstrap-state              # Provision hardened Entra-RBAC Terraform state SA
  ./dcsmcp-ctl.sh sync-state                   # Ensure both state containers exist
  ./dcsmcp-ctl.sh plan                         # Init & terraform plan stacks 01 -> 02
  ./dcsmcp-ctl.sh deploy                       # Init, plan & apply stacks 01 -> 02
  ./dcsmcp-ctl.sh sync-feeds                   # Upload MfgHub SQLite & Gold IoT feeds to /mnt/dcsdata Azure File Share
  ./dcsmcp-ctl.sh verify                       # Post-deploy Azure compliance posture audit (exit 0/2)
  ./dcsmcp-ctl.sh status                       # FinOps active resource check + git status
  ./dcsmcp-ctl.sh park                         # Non-destructive FinOps park (destroys Stack 02 Container App)
  ./dcsmcp-ctl.sh resume                       # Re-apply Stack 02 Container App
  ./dcsmcp-ctl.sh destroy                      # Safe reverse teardown (02 -> 01) with explicit confirmation

Runtime Environment Overrides:
  DCSMCP_ALERT_EMAIL=secops@yourdomain.com     # FinOps budget notification email
  DCSMCP_BUDGET_CAD=10                         # Monthly FinOps alert threshold (strict <= $10 CAD tax-inclusive)
  DCSMCP_CONTAINER_IMAGE=acr.azurecr.io/dcs-mcp-gateway:v0.3.0 # Required ACR image for Stack 02 deploy
  DCSMCP_SHARED_DB_PATH=/path/to/mfg_canonical.db # Optional: point directly to Project 1 SQLite DB
EOF
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || { echo "[ERROR] Missing required CLI: $1" >&2; exit 1; }
}

ensure_azure_login() {
  require_cmd az
  if ! az account show >/dev/null 2>&1; then
    az login --use-device-code
  fi
  export ARM_SUBSCRIPTION_ID="$(az account show --query id -o tsv)"
  export ARM_TENANT_ID="$(az account show --query tenantId -o tsv)"
  export ARM_USE_AZUREAD="true"
  local short_hash
  short_hash="$(printf '%s' "${ARM_SUBSCRIPTION_ID}" | sha256sum | cut -c1-8)"
  export TF_STATE_STORAGE_ACCOUNT="${TF_STATE_STORAGE_ACCOUNT:-stdcsstate${short_hash}}"
  echo "[OK] Azure Context: Sub=${ARM_SUBSCRIPTION_ID} | Tenant=${ARM_TENANT_ID} | StateSA=${TF_STATE_STORAGE_ACCOUNT}"
}

sync_state_containers() {
  ensure_azure_login
  local containers
  containers=$(grep -rhoE 'container_name\s*=\s*"[^"]+"' "${DCS_ROOT}/stacks" 2>/dev/null \
    | sed -E 's/.*"([^"]+)"/\1/' | sort -u || true)
  while IFS= read -r container; do
    [[ -z "${container}" ]] && continue
    echo "  -> Ensuring state container: ${container}"
    az storage container create \
      --name "${container}" \
      --account-name "${TF_STATE_STORAGE_ACCOUNT}" \
      --auth-mode login \
      --output none
  done <<< "${containers}"
  echo "[OK] All Terraform state containers ready."
}

has_tf_var() {
  grep -qE "variable[[:space:]]+\"${2}\"" "${1}"
}

build_runtime_var_args() {
  local vars_file="$1"
  RUNTIME_VAR_ARGS=()
  [[ -f "${vars_file}" ]] || return 0
  has_tf_var "${vars_file}" "tfstate_storage_account" && \
    RUNTIME_VAR_ARGS+=("-var=tfstate_storage_account=${TF_STATE_STORAGE_ACCOUNT}") || true
  has_tf_var "${vars_file}" "alert_email" && \
    RUNTIME_VAR_ARGS+=("-var=alert_email=${DCSMCP_ALERT_EMAIL:-secops-alerts@example.com}") || true
  has_tf_var "${vars_file}" "monthly_budget_cad" && \
    RUNTIME_VAR_ARGS+=("-var=monthly_budget_cad=${DCSMCP_BUDGET_CAD:-10}") || true
  if [[ -n "${DCSMCP_CONTAINER_IMAGE:-}" ]] && has_tf_var "${vars_file}" "container_image"; then
    RUNTIME_VAR_ARGS+=("-var=container_image=${DCSMCP_CONTAINER_IMAGE}")
  fi
  if [[ -n "${DCSMCP_ENTRA_JWKS_URL:-}" ]] && has_tf_var "${vars_file}" "entra_jwks_url"; then
    RUNTIME_VAR_ARGS+=("-var=entra_jwks_url=${DCSMCP_ENTRA_JWKS_URL}")
  fi
  if [[ -n "${DCSMCP_JWT_ISSUER:-}" ]] && has_tf_var "${vars_file}" "entra_issuer"; then
    RUNTIME_VAR_ARGS+=("-var=entra_issuer=${DCSMCP_JWT_ISSUER}")
  fi
  if [[ -n "${DCSMCP_SHARED_DB_PATH:-}" ]] && has_tf_var "${vars_file}" "shared_db_path"; then
    RUNTIME_VAR_ARGS+=("-var=shared_db_path=${DCSMCP_SHARED_DB_PATH}")
  fi
  if [[ -n "${DCSMCP_IOT_GOLD_PATH:-}" ]] && has_tf_var "${vars_file}" "iot_gold_path"; then
    RUNTIME_VAR_ARGS+=("-var=iot_gold_path=${DCSMCP_IOT_GOLD_PATH}")
  fi
  if [[ -n "${DCSMCP_AUDIT_DB_PATH:-}" ]] && has_tf_var "${vars_file}" "audit_db_path"; then
    RUNTIME_VAR_ARGS+=("-var=audit_db_path=${DCSMCP_AUDIT_DB_PATH}")
  fi
  if [[ -n "${DCSMCP_AUDIT_KEY_PATH:-}" ]] && has_tf_var "${vars_file}" "audit_key_path"; then
    RUNTIME_VAR_ARGS+=("-var=audit_key_path=${DCSMCP_AUDIT_KEY_PATH}")
  fi
  if [[ -n "${DCSMCP_DEMO_MODE:-}" ]] && has_tf_var "${vars_file}" "enable_demo_mode"; then
    RUNTIME_VAR_ARGS+=("-var=enable_demo_mode=${DCSMCP_DEMO_MODE}")
  fi
  if [[ -n "${DCSMCP_MAX_REPLICAS:-}" ]] && has_tf_var "${vars_file}" "max_replicas"; then
    RUNTIME_VAR_ARGS+=("-var=max_replicas=${DCSMCP_MAX_REPLICAS}")
  fi
}

run_stacks() {
  local mode="$1"
  require_cmd terraform
  sync_state_containers
  local stack_dir
  while IFS= read -r stack_dir; do
    [[ -z "${stack_dir}" ]] && continue
    echo "================================================================================"
    echo "[STACK] $(basename "${stack_dir}") (${mode})"
    echo "================================================================================"
    build_runtime_var_args "${stack_dir}/variables.tf"
    (
      cd "${stack_dir}"
      local lock_flag=()
      [[ -f ".terraform.lock.hcl" ]] && lock_flag=("-lockfile=readonly")
      terraform init -input=false "${lock_flag[@]}" \
        -backend-config="storage_account_name=${TF_STATE_STORAGE_ACCOUNT}"
      terraform plan -input=false "${RUNTIME_VAR_ARGS[@]}" -out=tfplan
      if [[ "${mode}" == "deploy" ]]; then
        terraform apply -input=false tfplan
      fi
      rm -f tfplan
    )
  done < <(find "${DCS_ROOT}/stacks" -mindepth 1 -maxdepth 1 -type d | sort)
  echo "[SUCCESS] Completed '${mode}' across all DCS-MCP Gateway stacks."
}

wsl_doctor() {
  echo "=== DCS-MCP Gateway v0.3.0 — WSL2 Workstation Doctor ==="
  local ok=0
  check_item() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
      printf "  [OK]      %-34s\n" "${label}"
    else
      printf "  [MISSING] %-34s\n" "${label}"
      ok=1
    fi
  }
  check_item "Python 3" command -v python3
  check_item "Python venv (~/.venvs/dcsmcp)" test -x "$HOME/.venvs/dcsmcp/bin/pytest"
  check_item "Terraform CLI" command -v terraform
  check_item "Azure CLI (az)" command -v az
  check_item "Gitleaks CLI" command -v gitleaks
  check_item "Docker CLI" command -v docker
  check_item "Node/npx (optional Promptfoo)" command -v npx
  if [[ "$ok" -eq 0 ]]; then
    echo "[SUCCESS] WSL2 workstation is ready for DCS-MCP Gateway."
  else
    echo "[WARN] Missing prerequisites detected. Run: ${DCS_ROOT}/setup-wsl-workstation.sh"
  fi
}

run_oracle_suite() {
  mkdir -p "${DCS_ROOT}/eval_reports"
  echo "=== [1/2] Running pytest (ABAC, Policy Oracle, Mutation Test, Law 25 PII, MCP API, Ed25519 Ledger) ==="
  PYTHONPATH="${DCS_ROOT}:${DCS_ROOT}/src" "${PYTHON_BIN}" -m pytest "${DCS_ROOT}/tests" -v
  echo "=== [2/2] Running Full Authorization Proof Harness & Latency Benchmark ($0) ==="
  PYTHONPATH="${DCS_ROOT}:${DCS_ROOT}/src" "${PYTHON_BIN}" "${DCS_ROOT}/eval/run_authorization_harness.py" \
    --output "${DCS_ROOT}/eval_reports/authorization_proof.json"
  echo "[SUCCESS] Authorization Proof Harness + Mutation Test passed."
}

run_offline_validate() {
  require_cmd terraform
  echo "=== [1/3] Terraform fmt -check & validate ==="
  terraform fmt -check -recursive "${DCS_ROOT}/modules" "${DCS_ROOT}/stacks"
  for stack in "${DCS_ROOT}"/stacks/*; do
    echo "  -> Validating $(basename "${stack}")..."
    (cd "${stack}" && terraform init -backend=false >/dev/null && terraform validate)
  done
  if [[ -x "$HOME/.venvs/dcsmcp/bin/bandit" ]]; then
    echo "=== [2/3] Bandit Python SAST ==="
    "$HOME/.venvs/dcsmcp/bin/bandit" -r "${DCS_ROOT}/src" "${DCS_ROOT}/eval" "${DCS_ROOT}/scripts" -ll
  fi
  if [[ -x "$HOME/.venvs/dcsmcp/bin/checkov" ]]; then
    echo "=== [3/3] Checkov IaC Audit ==="
    "$HOME/.venvs/dcsmcp/bin/checkov" --config-file "${DCS_ROOT}/.checkov.yaml" -d "${DCS_ROOT}" --compact --quiet
  fi
  echo "[SUCCESS] Offline validation complete."
}

sync_manufacturing_feeds() {
  ensure_azure_login
  require_cmd terraform
  local rg sa share sql_src iot_src
  rg="$(cd "${DCS_ROOT}/stacks/01-gateway-foundation" && terraform output -raw resource_group_name)"
  sa="$(cd "${DCS_ROOT}/stacks/01-gateway-foundation" && terraform output -raw dcsdata_storage_account_name)"
  share="$(cd "${DCS_ROOT}/stacks/01-gateway-foundation" && terraform output -raw dcsdata_file_share_name)"
  sql_src="${DCSMCP_LOCAL_SQL_FEED:-${DCS_ROOT}/../mfg-integration-hub/synthetic_data/mfg_canonical.db}"
  iot_src="${DCSMCP_LOCAL_IOT_FEED:-${DCS_ROOT}/../mfg-integration-hub/synthetic_data/lakehouse/gold/iot_cell_anomalies_dcs.json}"

  [[ -f "${sql_src}" ]] || { echo "[ERROR] Missing SQL feed: ${sql_src} (run mfg-integration-hub simulator first)" >&2; exit 1; }
  [[ -f "${iot_src}" ]] || { echo "[ERROR] Missing Gold IoT feed: ${iot_src} (run mfg-integration-hub medallion pipeline first)" >&2; exit 1; }

  local key
  key="$(az storage account keys list --resource-group "${rg}" --account-name "${sa}" --query "[0].value" -o tsv)"
  echo "=== Uploading manufacturing feeds to Azure File Share ${sa}/${share} (/mnt/dcsdata) ==="
  az storage file upload --account-name "${sa}" --account-key "${key}" --share-name "${share}" \
    --source "${sql_src}" --path "mfg_canonical.db" --output none
  az storage file upload --account-name "${sa}" --account-key "${key}" --share-name "${share}" \
    --source "${iot_src}" --path "iot_cell_anomalies_dcs.json" --output none
  echo "[OK] Uploaded mfg_canonical.db and iot_cell_anomalies_dcs.json to ${sa}/${share}."
}

case "${1:-}" in
  setup-wsl)       shift; "${DCS_ROOT}/setup-wsl-workstation.sh" "$@" ;;
  doctor)          wsl_doctor ;;
  test-oracle)     run_oracle_suite ;;
  audit-cbom)
    mkdir -p "${DCS_ROOT}/audit_reports"
    PYTHONPATH="${DCS_ROOT}:${DCS_ROOT}/src" "${PYTHON_BIN}" "${DCS_ROOT}/scripts/audit_pqc_cbom.py" \
      --input-dump "${DCS_ROOT}/eval/dumps/multicloud_crypto_inventory_dump.json" \
      --output "${DCS_ROOT}/audit_reports/itsm_40_001_cbom.cdx.json"
    ;;
  test-redteam)
    require_cmd npx
    (cd "${DCS_ROOT}/eval" && npx --yes promptfoo@latest eval -c promptfooconfig.yaml)
    ;;
  validate)        run_offline_validate ;;
  preflight)       ensure_azure_login ;;
  bootstrap-state) "${DCS_ROOT}/scripts/00-bootstrap-state.sh" ;;
  sync-state)      sync_state_containers ;;
  plan)            run_stacks "plan" ;;
  deploy)          run_stacks "deploy" ;;
  sync-feeds)      sync_manufacturing_feeds ;;
  verify)
    ensure_azure_login
    mkdir -p "${DCS_ROOT}/audit_reports"
    "${PYTHON_BIN}" "${DCS_ROOT}/scripts/audit_dcs_posture.py" \
      --output "${DCS_ROOT}/audit_reports/dcs_posture.json"
    ;;
  status)
    ensure_azure_login
    az resource list --tag Workload="DCS-MCP-Gateway" \
      --query "[].{Name:name, Type:type, RG:resourceGroup, Location:location}" -o table || true
    ;;
  park)            ensure_azure_login; "${DCS_ROOT}/scripts/manage-lifecycle.sh" park ;;
  resume)          ensure_azure_login; "${DCS_ROOT}/scripts/manage-lifecycle.sh" resume ;;
  destroy)         ensure_azure_login; "${DCS_ROOT}/scripts/manage-lifecycle.sh" destroy-all ;;
  *)               usage; exit 1 ;;
esac
