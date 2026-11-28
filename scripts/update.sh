#!/usr/bin/env bash

# ==============================================================================
# VDL Email Gateway - Auto Update Script
# Usage: ./scripts/update.sh
# ==============================================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SERVICE_NAME="vdl-mail-gateway"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] Please run with sudo or as root: sudo ./scripts/update.sh${NC}"
    exit 1
fi

echo -e "${BLUE}======================================================${NC}"
echo -e "${BLUE}          Updating VDL Email Gateway                  ${NC}"
echo -e "${BLUE}======================================================${NC}"

cd "${APP_DIR}"

export PATH=$PATH:/usr/local/go/bin

echo -e "\n${YELLOW}[1/4] Pulling latest updates from Git repository...${NC}"
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "main")
git fetch origin "${BRANCH}"
git reset --hard "origin/${BRANCH}"

echo -e "\n${YELLOW}[2/4] Downloading Go module dependencies...${NC}"
go mod tidy

echo -e "\n${YELLOW}[3/4] Compiling updated binary...${NC}"
mkdir -p "${APP_DIR}/bin"
CGO_ENABLED=0 go build -ldflags "-s -w" -o "${APP_DIR}/bin/vdl_mail_gateway" ./cmd/server
echo -e "${GREEN}Build complete.${NC}"

# Ensure firewall ports are open
ufw allow 587/tcp comment "VDL Gateway SMTP 587" 2>/dev/null || true
ufw allow 465/tcp comment "VDL Gateway SMTPS 465" 2>/dev/null || true
ufw allow 2525/tcp comment "VDL Gateway SMTP 2525" 2>/dev/null || true

echo -e "\n${YELLOW}[4/4] Restarting systemd service (${SERVICE_NAME})...${NC}"
systemctl restart "${SERVICE_NAME}"

sleep 1

echo -e "\n${GREEN}======================================================${NC}"
echo -e "${GREEN}        VDL Email Gateway Updated Successfully!       ${NC}"
echo -e "${GREEN}======================================================${NC}"
systemctl status "${SERVICE_NAME}" --no-pager
