#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
docker build -t honeypot-ssh:latest -f Dockerfile.session .
echo "Built image: honeypot-ssh:latest"
