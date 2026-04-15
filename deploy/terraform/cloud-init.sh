#!/bin/bash
# Minimal first-boot prep only.
# Code sync and application provisioning happen later via SSH (KB-031 / KB-036).
set -euo pipefail
exec > >(tee /var/log/eu-compliance-cloud-init.log) 2>&1

echo "[cloud-init] EU Compliance Scanner bootstrap starting at $(date -u)"

echo "[cloud-init] No runtime provisioning is performed in cloud-init."
echo "[cloud-init] SSH-first bootstrap complete at $(date -u)"
