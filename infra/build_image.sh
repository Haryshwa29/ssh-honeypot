#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
docker build -t honeypot-ssh:latest session
docker build -t honeypot-gateway:latest gateway
docker build -t honeypot-web:latest web
echo "Built: honeypot-ssh:latest honeypot-gateway:latest honeypot-web:latest"
