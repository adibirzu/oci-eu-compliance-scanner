#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# EU Compliance Scanner — Standalone Deployment Setup
# For any OCI instance (OL8/OL9, 1+ OCPU)
# ═══════════════════════════════════════════════════════════════
set -euo pipefail

SERVICE_NAME="eu-compliance-scanner"
APP_USER="${APP_USER:-opc}"
APP_HOME="$(getent passwd "$APP_USER" | cut -d: -f6)"
INSTALL_DIR="${APP_HOME}/eu-compliance-scanner"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "═══ EU Compliance Scanner Setup ═══"

# Check required arg
if [ -z "${1:-}" ]; then
    echo "Usage: $0 <TENANCY_OCID> [AUTH_MODE] [PORT] [ENABLE_CRON] [SCAN_TIME] [REGION]"
    echo "  AUTH_MODE: instance_principal (default) or config"
    echo "  Optional environment:"
    echo "    EU_COMPLIANCE_ALLOWED_ORIGINS='https://cp.octodemo.cloud,https://cp.*'"
    echo "    EU_COMPLIANCE_API_TOKEN='<optional bearer token>'"
    echo "    EU_COMPLIANCE_REGION_SCOPE='subscribed|current'"
    echo "    EU_COMPLIANCE_MAX_COMPARTMENTS='0'"
    exit 1
fi
TENANCY_OCID="$1"
AUTH_MODE="${2:-instance_principal}"
PORT="${3:-8080}"
ENABLE_CRON="${4:-true}"
SCAN_TIME="${5:-02:00}"
REGION="${6:-${OCI_CLI_REGION:-}}"
ALLOWED_ORIGINS="${EU_COMPLIANCE_ALLOWED_ORIGINS:-https://cp.octodemo.cloud,https://cp.*}"
API_TOKEN="${EU_COMPLIANCE_API_TOKEN:-}"
REGION_SCOPE="${EU_COMPLIANCE_REGION_SCOPE:-subscribed}"
MAX_COMPARTMENTS="${EU_COMPLIANCE_MAX_COMPARTMENTS:-0}"

run_as_user() {
    sudo -H -u "$APP_USER" "$@"
}

# 1. Install OCI CLI if missing
if ! command -v oci &>/dev/null && ! [ -f "${APP_HOME}/.local/bin/oci" ]; then
    echo "[1/5] Installing OCI CLI..."
    run_as_user python3 -m pip install --user oci-cli
else
    echo "[1/5] OCI CLI found."
fi

# 2. Copy scanner files
echo "[2/5] Installing scanner to ${INSTALL_DIR}..."
install -d -m 755 -o "$APP_USER" -g "$APP_USER" "${INSTALL_DIR}"
rsync -az --delete \
    --exclude='.git' \
    --exclude='.pytest_cache' \
    --exclude='__pycache__' \
    --exclude='.venv' \
    --exclude='deploy/terraform/.terraform' \
    --exclude='deploy/terraform/terraform.tfstate' \
    --exclude='deploy/terraform/terraform.tfstate.backup' \
    "${REPO_ROOT}/" "${INSTALL_DIR}/"
chown -R "$APP_USER":"$APP_USER" "${INSTALL_DIR}"

echo "[2/5] Installing Python dependencies..."
if [ -f "${INSTALL_DIR}/requirements.txt" ]; then
    run_as_user python3 -m pip install --user -r "${INSTALL_DIR}/requirements.txt"
fi

# 3. Configure systemd service
echo "[3/5] Configuring systemd service..."
AUTH_ARGS="--auth instance_principal"
if [ "${AUTH_MODE}" = "config" ]; then
    AUTH_ARGS="--auth config --profile DEFAULT"
fi
REGION_ARGS=""
if [ -n "${REGION}" ]; then
    REGION_ARGS="--region ${REGION}"
fi

sed \
    -e "s|TENANCY_OCID_PLACEHOLDER|${TENANCY_OCID}|g" \
    -e "s|PORT_PLACEHOLDER|${PORT}|g" \
    -e "s|AUTH_ARGS_PLACEHOLDER|${AUTH_ARGS}|g" \
    -e "s|REGION_ARGS_PLACEHOLDER|${REGION_ARGS}|g" \
    -e "s|ALLOWED_ORIGINS_PLACEHOLDER|${ALLOWED_ORIGINS}|g" \
    -e "s|API_TOKEN_PLACEHOLDER|${API_TOKEN}|g" \
    -e "s|REGION_SCOPE_PLACEHOLDER|${REGION_SCOPE}|g" \
    -e "s|MAX_COMPARTMENTS_PLACEHOLDER|${MAX_COMPARTMENTS}|g" \
    "${INSTALL_DIR}/deploy/eu-compliance-scanner.service" > "/etc/systemd/system/${SERVICE_NAME}.service"

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

# 4. Setup daily cron scan
if [ "${ENABLE_CRON}" = "true" ]; then
    echo "[4/5] Setting up daily scan cron (${SCAN_TIME} UTC)..."
    HOUR="$(echo "${SCAN_TIME}" | cut -d: -f1)"
    MINUTE="$(echo "${SCAN_TIME}" | cut -d: -f2)"
    CRON_AUTH=""
    if [ -n "${API_TOKEN}" ]; then
        CRON_AUTH="-H 'X-API-Token: ${API_TOKEN}'"
    fi
    CRON_CMD="${MINUTE} ${HOUR} * * * curl -s ${CRON_AUTH} -X POST http://localhost:${PORT}/api/eu/scan >/dev/null 2>&1"
    (crontab -u "$APP_USER" -l 2>/dev/null | grep -v "/api/eu/scan"; echo "${CRON_CMD}") | crontab -u "$APP_USER" -
else
    echo "[4/5] Daily cron disabled."
fi

# 5. Verify
echo "[5/5] Verifying..."
sleep 3
if curl -s "http://localhost:${PORT}/health" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'Scanner v{d.get(\"scanner\",\"?\")} - Status: {d.get(\"status\",\"?\")}')"; then
    echo ""
    echo "═══ Setup Complete ═══"
    echo "Scanner API: http://localhost:${PORT}"
    echo "Tenancy: ${TENANCY_OCID}"
    echo "Auth: ${AUTH_MODE}"
    echo "Region: ${REGION:-auto}"
    echo "Region scope: ${REGION_SCOPE}"
    echo "Compartment cap: ${MAX_COMPARTMENTS:-0} (0 means all)"
    echo "Allowed origins: ${ALLOWED_ORIGINS}"
    echo "API token required: $([ -n "${API_TOKEN}" ] && echo yes || echo no)"
    echo "Daily scan: ${SCAN_TIME} UTC"
    echo ""
    if [ -n "${API_TOKEN}" ]; then
        echo "Test: curl -H 'X-API-Token: <token>' http://localhost:${PORT}/api/eu/summary"
        echo "Scan: curl -H 'X-API-Token: <token>' -X POST http://localhost:${PORT}/api/eu/scan"
    else
        echo "Test: curl http://localhost:${PORT}/api/eu/summary"
        echo "Scan: curl -X POST http://localhost:${PORT}/api/eu/scan"
    fi
else
    echo "WARNING: Service may not have started. Check: systemctl status ${SERVICE_NAME}"
    systemctl status "${SERVICE_NAME}" --no-pager || true
fi
