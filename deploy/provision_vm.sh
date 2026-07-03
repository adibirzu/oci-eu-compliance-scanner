#!/bin/bash
# Idempotent VM provisioning for the EU compliance scanner.
set -euo pipefail

SOURCE_DIR=""
TENANCY_OCID=""
AUTH_MODE="instance_principal"
SCANNER_PORT="8080"
ENABLE_CRON="true"
SCAN_TIME="02:00"
REGION="${OCI_CLI_REGION:-}"
APP_USER="${APP_USER:-opc}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --source-dir) SOURCE_DIR="$2"; shift 2 ;;
        --tenancy-ocid) TENANCY_OCID="$2"; shift 2 ;;
        --auth-mode) AUTH_MODE="$2"; shift 2 ;;
        --scanner-port) SCANNER_PORT="$2"; shift 2 ;;
        --enable-cron) ENABLE_CRON="$2"; shift 2 ;;
        --scan-time) SCAN_TIME="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --app-user) APP_USER="$2"; shift 2 ;;
        *)
            echo "Unknown arg: $1" >&2
            exit 1
            ;;
    esac
done

if [[ -z "$SOURCE_DIR" || -z "$TENANCY_OCID" ]]; then
    echo "Usage: $0 --source-dir DIR --tenancy-ocid OCID [--auth-mode instance_principal|config] [--scanner-port 8080] [--enable-cron true|false] [--scan-time HH:MM]" >&2
    exit 1
fi

if [[ ! -d "$SOURCE_DIR" ]]; then
    echo "Source dir not found: $SOURCE_DIR" >&2
    exit 1
fi

step() { echo ">>> [$1] $2"; }

step "1/5" "Disabling firewalld and packagekit..."
systemctl disable --now firewalld 2>/dev/null || true
systemctl disable --now packagekit 2>/dev/null || true

step "2/5" "Installing system packages..."
python_packages=(python39 python39-pip)
dnf install -y git rsync curl jq "${python_packages[@]}" >/dev/null 2>&1 || \
    yum install -y git rsync curl jq "${python_packages[@]}" >/dev/null 2>&1 || \
    dnf install -y git rsync curl jq python3 python3-pip >/dev/null 2>&1 || \
    yum install -y git rsync curl jq python3 python3-pip >/dev/null 2>&1

if command -v python3.9 >/dev/null 2>&1; then
    alternatives --set python3 /usr/bin/python3.9 2>/dev/null || true
fi

step "3/5" "Installing OCI CLI and Python build dependencies..."
sudo -H -u "$APP_USER" python3 -m pip install --user --upgrade pip setuptools wheel >/dev/null
sudo -H -u "$APP_USER" python3 -m pip install --user --upgrade oci-cli >/dev/null

step "4/5" "Syncing repo payload to target home..."
APP_HOME="$(getent passwd "$APP_USER" | cut -d: -f6)"
INSTALL_DIR="$APP_HOME/eu-compliance-scanner"
install -d -m 755 -o "$APP_USER" -g "$APP_USER" "$INSTALL_DIR"
rsync -az --delete \
    --exclude='.git' \
    --exclude='.pytest_cache' \
    --exclude='__pycache__' \
    --exclude='.venv' \
    --exclude='deploy/terraform/.terraform' \
    --exclude='deploy/terraform/terraform.tfstate' \
    --exclude='deploy/terraform/terraform.tfstate.backup' \
    "$SOURCE_DIR/" "$INSTALL_DIR/"
chown -R "$APP_USER":"$APP_USER" "$INSTALL_DIR"

step "5/5" "Configuring and starting scanner service..."
bash "$INSTALL_DIR/deploy/setup.sh" "$TENANCY_OCID" "$AUTH_MODE" "$SCANNER_PORT" "$ENABLE_CRON" "$SCAN_TIME" "$REGION"

echo ">>> Waiting for local scanner health..."
for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${SCANNER_PORT}/health" >/dev/null 2>&1; then
        echo ">>> Scanner is healthy."
        exit 0
    fi
    sleep 2
done

echo "Scanner service did not become healthy in time." >&2
systemctl status eu-compliance-scanner --no-pager || true
exit 1
