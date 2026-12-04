# WSL2 Ubuntu Workstation Setup — DCS-MCP Gateway

```bash
cp -r /mnt/c/Users/ARND/Documents/dcs-mcp-gateway ~/dcs-mcp-gateway
cd ~/dcs-mcp-gateway
chmod +x setup-wsl-workstation.sh dcsmcp-ctl.sh scripts/*.sh

# 1. Bootstrap & verify
./setup-wsl-workstation.sh --skip-docker
./dcsmcp-ctl.sh doctor

# 2. Point directly to Project 1's seeded SQLite database (optional; falls back to identical built-in mirror)
export DCSMCP_SHARED_DB_PATH="$HOME/mfg-integration-hub/synthetic_data/mfg_canonical.db"
./dcsmcp-ctl.sh test-oracle
./dcsmcp-ctl.sh validate

# 3. Optional rootless Docker container smoke test ($0)
docker compose up -d --build
sleep 2 && curl -fsS http://127.0.0.1:8081/healthz && echo ""
docker compose down

# 4. Ephemeral Azure deploy + compliance audit + teardown
az login --use-device-code
./dcsmcp-ctl.sh bootstrap-state
./dcsmcp-ctl.sh deploy
./dcsmcp-ctl.sh verify
./dcsmcp-ctl.sh destroy
```
