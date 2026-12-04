#!/usr/bin/env bash
# ==============================================================================
# DCS-MCP Gateway (v0.1.0) — Hardened WSL2 Ubuntu Workstation Bootstrapper
# Idempotently installs: Python 3 venv (~/.venvs/dcsmcp), Node.js (for Promptfoo),
# Terraform, Azure CLI, Checksum-Verified Gitleaks, Checkov, and optional Docker.
# ==============================================================================
set -Eeuo pipefail

TMPDIR_WORK="$(mktemp -d)"
cleanup() { rm -rf "${TMPDIR_WORK}"; }
trap cleanup EXIT

SKIP_DOCKER="false"
GITLEAKS_VER="8.21.2"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for arg in "$@"; do
  case "$arg" in
    --skip-docker) SKIP_DOCKER="true" ;;
    *) echo "[WARN] Unknown flag ignored: $arg" ;;
  esac
done

echo "================================================================================"
echo " DCS-MCP Gateway — WSL2 Ubuntu Workstation Bootstrap"
echo "================================================================================"

echo "[1/4] Installing base utilities, Python 3 & SQLite..."
sudo apt-get update -y
sudo apt-get install -y \
  ca-certificates unzip jq curl git gnupg lsb-release \
  python3 python3-pip python3-venv sqlite3

echo "[2/4] Checking Terraform, Azure CLI & Gitleaks..."
if ! command -v terraform >/dev/null 2>&1; then
  curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor --yes -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" \
    | sudo tee /etc/apt/sources.list.d/hashicorp.list >/dev/null
  sudo apt-get update -y && sudo apt-get install -y terraform
else
  echo "  -> [OK] Terraform: $(terraform -version | head -n 1)"
fi

if ! command -v az >/dev/null 2>&1; then
  sudo mkdir -p /etc/apt/keyrings
  curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor | sudo tee /etc/apt/keyrings/microsoft.gpg >/dev/null
  sudo chmod go+r /etc/apt/keyrings/microsoft.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/azure-cli/ $(lsb_release -cs) main" \
    | sudo tee /etc/apt/sources.list.d/azure-cli.list >/dev/null
  sudo apt-get update -y && sudo apt-get install -y azure-cli
else
  echo "  -> [OK] Azure CLI: $(az version --query '"azure-cli"' -o tsv)"
fi

if ! command -v gitleaks >/dev/null 2>&1; then
  GL_TARBALL="gitleaks_${GITLEAKS_VER}_linux_x64.tar.gz"
  GL_BASE="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}"
  curl -fsSL "${GL_BASE}/${GL_TARBALL}" -o "${TMPDIR_WORK}/${GL_TARBALL}"
  curl -fsSL "${GL_BASE}/gitleaks_${GITLEAKS_VER}_checksums.txt" -o "${TMPDIR_WORK}/checksums.txt"
  (cd "${TMPDIR_WORK}" && grep " ${GL_TARBALL}$" checksums.txt | sha256sum -c -)
  sudo tar -xzf "${TMPDIR_WORK}/${GL_TARBALL}" -C /usr/local/bin gitleaks
  sudo chmod 0755 /usr/local/bin/gitleaks
else
  echo "  -> [OK] Gitleaks: $(gitleaks version)"
fi

if [[ "${SKIP_DOCKER}" == "true" ]]; then
  echo "[3/4] Skipping Docker Engine (--skip-docker)."
else
  echo "[3/4] Checking Docker Engine..."
  if ! command -v docker >/dev/null 2>&1; then
    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" \
      | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
    sudo apt-get update -y
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    sudo groupadd --system docker 2>/dev/null || true
    sudo usermod -aG docker "$USER"
  else
    echo "  -> [OK] Docker: $(docker --version)"
  fi
fi

echo "[4/4] Setting up pinned Python venv (~/.venvs/dcsmcp)..."
VENV_DIR="$HOME/.venvs/dcsmcp"
PY_MINOR="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"

if [[ -x "${VENV_DIR}/bin/python" ]]; then
  VENV_PY="$("${VENV_DIR}/bin/python" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
  if [[ "${VENV_PY}" == "3.14" ]] || [[ "${VENV_PY}" > "3.13" ]]; then
    echo "  -> Recreating venv (Checkov requires Python <= 3.13; found ${VENV_PY})..."
    rm -rf "${VENV_DIR}"
  fi
fi

if [[ ! -d "${VENV_DIR}" ]]; then
  if command -v python3.13 >/dev/null 2>&1; then
    python3.13 -m venv "${VENV_DIR}"
  elif command -v python3.12 >/dev/null 2>&1; then
    python3.12 -m venv "${VENV_DIR}"
  elif [[ "${PY_MINOR}" == "3.10" || "${PY_MINOR}" == "3.11" || "${PY_MINOR}" == "3.12" || "${PY_MINOR}" == "3.13" ]]; then
    python3 -m venv "${VENV_DIR}"
  else
    echo "  -> System Python is ${PY_MINOR} (Checkov supports 3.10-3.13); provisioning Python 3.12 via uv..."
    export PATH="$HOME/.local/bin:$PATH"
    if ! command -v uv >/dev/null 2>&1; then
      curl -LsSf https://astral.sh/uv/install.sh | sh
    fi
    uv venv --python 3.12 --seed "${VENV_DIR}"
  fi
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
pip install --upgrade pip >/dev/null
pip install --prefer-binary -r "${SCRIPT_DIR}/requirements.txt" pytest==8.3.4 bandit==1.8.0 checkov==3.4.14 >/dev/null

if ! grep -q 'alias dcsmcp-env=' "$HOME/.bashrc" 2>/dev/null; then
  echo 'alias dcsmcp-env="source ~/.venvs/dcsmcp/bin/activate"' >> "$HOME/.bashrc"
fi

echo ""
echo "================================================================================"
echo " DCS-MCP Gateway WSL2 Bootstrap Complete!"
echo " Next steps:"
echo "   1. ${SCRIPT_DIR}/dcsmcp-ctl.sh doctor"
echo "   2. ${SCRIPT_DIR}/dcsmcp-ctl.sh test-oracle"
echo "   3. ${SCRIPT_DIR}/dcsmcp-ctl.sh validate"
echo "================================================================================"
