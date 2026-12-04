#!/usr/bin/env bash
# ==============================================================================
# DCS-MCP Gateway — Hardened Entra-RBAC Terraform Remote State Bootstrap
# ==============================================================================
set -Eeuo pipefail
trap 'echo "[ERROR] Bootstrap failed at line ${LINENO}." >&2' ERR

for cmd in az sha256sum; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "[ERROR] Required command '${cmd}' missing." >&2; exit 1; }
done
az account show >/dev/null 2>&1 || { echo "[ERROR] Run 'az login --use-device-code' first." >&2; exit 1; }

LOCATION="canadacentral"
RG_NAME="rg-dcsmcp-tfstate-prod-cc-01"
SUB_ID=$(az account show --query id -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)
SHORT_HASH=$(printf '%s' "$SUB_ID" | sha256sum | cut -c1-8)
STORAGE_ACCOUNT="stdcsstate${SHORT_HASH}"

echo "[1/5] Ensuring Terraform State Resource Group (${RG_NAME})..."
az group create --name "$RG_NAME" --location "$LOCATION" \
  --tags Workload="DCS-MCP-Gateway" Environment="Lab-Reference" CostCenter="CC-300-DCS-AI-Security" DataClassification="Internal" \
  --output none

echo "[2/5] Ensuring Hardened State Storage Account (${STORAGE_ACCOUNT}) (Shared Keys Disabled)..."
az storage account create --name "$STORAGE_ACCOUNT" --resource-group "$RG_NAME" --location "$LOCATION" \
  --sku Standard_LRS --kind StorageV2 --min-tls-version TLS1_2 --allow-blob-public-access false \
  --allow-shared-key-access false --https-only true --output none

echo "[3/5] Enabling Blob Versioning & 30-Day Soft-Delete..."
az storage account blob-service-properties update \
  --account-name "$STORAGE_ACCOUNT" --resource-group "$RG_NAME" \
  --enable-versioning true --enable-delete-retention true --delete-retention-days 30 \
  --enable-container-delete-retention true --container-delete-retention-days 30 --output none

echo "[4/5] Assigning 'Storage Blob Data Owner' via Entra RBAC..."
CURRENT_USER_OID=$(az ad signed-in-user show --query id -o tsv)
STORAGE_ID=$(az storage account show --name "$STORAGE_ACCOUNT" --resource-group "$RG_NAME" --query id -o tsv)
az role assignment create --assignee-object-id "$CURRENT_USER_OID" --assignee-principal-type User \
  --role "Storage Blob Data Owner" --scope "$STORAGE_ID" --output none || true

echo "[5/5] Creating isolated state containers for both DCS-MCP Gateway stacks..."
for CONTAINER in "tfstate-dcs-01-foundation" "tfstate-dcs-02-workload"; do
  ATTEMPT=1
  until az storage container create --name "$CONTAINER" --account-name "$STORAGE_ACCOUNT" --auth-mode login --output none 2>/dev/null; do
    (( ATTEMPT >= 6 )) && { echo "[ERROR] Failed creating container '${CONTAINER}'." >&2; exit 1; }
    echo "  -> Waiting 15s for Entra RBAC propagation (${ATTEMPT}/6)..."
    sleep 15
    ((ATTEMPT++))
  done
  echo "  -> Ready: ${CONTAINER}"
done

cat <<EOF

================================================================================
DCS-MCP GATEWAY STATE BOOTSTRAP COMPLETE!
export ARM_SUBSCRIPTION_ID="${SUB_ID}"
export ARM_TENANT_ID="${TENANT_ID}"
export ARM_USE_AZUREAD=true
export TF_STATE_STORAGE_ACCOUNT="${STORAGE_ACCOUNT}"
================================================================================
EOF
