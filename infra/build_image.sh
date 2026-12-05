#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
docker build -t honeypot-ssh:latest session
docker build -t honeypot-gateway:latest gateway
echo "Built: honeypot-ssh:latest honeypot-gateway:latest"
