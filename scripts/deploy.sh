#!/usr/bin/env bash

# ==============================================================================
# VDL Email Gateway - Management & Deployment Script for Ubuntu
# Actions: install | uninstall | start | stop | restart | status
# ==============================================================================

set -e

SERVICE_NAME="vdl-mail-gateway"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

# Colors for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Determine project directory (parent of scripts/)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[ERROR] This action must be run as root (or with sudo).${NC}"
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# ACTION: INSTALL
# ------------------------------------------------------------------------------
do_install() {
    check_root
    echo -e "${CYAN}======================================================${NC}"
    echo -e "${CYAN}        VDL Email Gateway - Ubuntu Installer         ${NC}"
    echo -e "${CYAN}======================================================${NC}"

    echo -e "\n${BLUE}[1/7] Updating apt & installing system dependencies...${NC}"
    apt-get update -y
    apt-get install -y curl git ufw certbot openssl build-essential

    # Ensure Go >= 1.22 is installed
    echo -e "\n${BLUE}[2/7] Checking Go environment...${NC}"
    export PATH=$PATH:/usr/local/go/bin
    if ! command -v go &>/dev/null; then
        echo -e "${YELLOW}Go is not installed. Installing Go 1.22.8...${NC}"
        GO_TARBALL="go1.22.8.linux-amd64.tar.gz"
        curl -sSLO "https://go.dev/dl/${GO_TARBALL}"
        rm -rf /usr/local/go && tar -C /usr/local -xzf "${GO_TARBALL}"
        rm -f "${GO_TARBALL}"
        export PATH=$PATH:/usr/local/go/bin
        echo "export PATH=\$PATH:/usr/local/go/bin" >> /etc/profile
    fi
    echo -e "${GREEN}Go version: $(go version)${NC}"

    # Prompt interactive configurations
    echo -e "\n${BLUE}[3/7] Gateway Configuration Setup${NC}"

    # Domain
    read -p "Enter Domain Name (e.g. mail.example.com) [Press ENTER for localhost / IP]: " DOMAIN_NAME
    if [[ -z "$DOMAIN_NAME" ]]; then
        DOMAIN_NAME="localhost"
    fi

    # SSL Certificate
    TLS_CERT="certs/fullchain.pem"
    TLS_KEY="certs/privkey.pem"
    mkdir -p "${APP_DIR}/certs"

    if [[ "$DOMAIN_NAME" != "localhost" ]]; then
        read -p "Do you want to obtain a free Let's Encrypt SSL certificate for '${DOMAIN_NAME}'? (y/N): " USE_LETSENCRYPT
        if [[ "$USE_LETSENCRYPT" =~ ^[Yy]$ ]]; then
            read -p "Enter contact email for Let's Encrypt notifications: " LE_EMAIL
            echo -e "${YELLOW}Running certbot standalone (ensure ports 80 is not blocked)...${NC}"
            certbot certonly --standalone -d "${DOMAIN_NAME}" --non-interactive --agree-tos -m "${LE_EMAIL}" --preferred-challenges http || {
                echo -e "${RED}Certbot failed. Falling back to self-signed certificate...${NC}"
            }
            if [[ -f "/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem" ]]; then
                TLS_CERT="/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem"
                TLS_KEY="/etc/letsencrypt/live/${DOMAIN_NAME}/privkey.pem"
                echo -e "${GREEN}Let's Encrypt certificates configured.${NC}"
            fi
        fi
    fi

    # Fallback to self-signed cert if cert doesn't exist
    if [[ ! -f "$TLS_CERT" ]]; then
        echo -e "${YELLOW}Generating self-signed SSL certificate for TLS encryption...${NC}"
        openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
            -keyout "${APP_DIR}/certs/privkey.pem" \
            -out "${APP_DIR}/certs/fullchain.pem" \
            -subj "/CN=${DOMAIN_NAME}/O=VDL Gateway" 2>/dev/null
        TLS_CERT="certs/fullchain.pem"
        TLS_KEY="certs/privkey.pem"
        echo -e "${GREEN}Self-signed certificate generated at certs/${NC}"
    fi

    # Ports
    read -p "Enter Web Dashboard / API Port [default: 8080]: " INPUT_HTTP_PORT
    HTTP_PORT=${INPUT_HTTP_PORT:-8080}

    read -p "Enter Inbound SMTP Port (Plain/STARTTLS) [default: 2525]: " INPUT_SMTP_PORT
    SMTP_PORT=${INPUT_SMTP_PORT:-2525}

    read -p "Enter Inbound SMTP SSL/TLS Port (Implicit 465) [default: 465]: " INPUT_SMTP_TLS_PORT
    SMTP_TLS_PORT=${INPUT_SMTP_TLS_PORT:-465}

    # Admin Credentials
    read -p "Enter Admin Dashboard Username [default: admin]: " INPUT_ADMIN_USER
    ADMIN_USER=${INPUT_ADMIN_USER:-admin}

    DEFAULT_ADMIN_PASS=$(openssl rand -base64 12 | tr -dc 'a-zA-Z0-9' | head -c 12)
    read -p "Enter Admin Password [press Enter to auto-generate: ${DEFAULT_ADMIN_PASS}]: " INPUT_ADMIN_PASS
    ADMIN_PASS=${INPUT_ADMIN_PASS:-$DEFAULT_ADMIN_PASS}

    JWT_SECRET=$(openssl rand -hex 32)

    # Write .env
    echo -e "\n${BLUE}[4/7] Generating configuration (.env)...${NC}"
    cat <<EOF > "${APP_DIR}/.env"
# Auto-generated by deploy.sh on $(date)
HOST=0.0.0.0
HTTP_PORT=${HTTP_PORT}
SMTP_PORT=${SMTP_PORT}
SMTP_TLS_PORT=${SMTP_TLS_PORT}
SMTP_DOMAIN=${DOMAIN_NAME}

TLS_CERT_FILE=${TLS_CERT}
TLS_KEY_FILE=${TLS_KEY}
SMTP_ALLOW_INSECURE_AUTH=true

DB_PATH=data/gateway.db

ADMIN_USER=${ADMIN_USER}
ADMIN_PASSWORD=${ADMIN_PASS}
JWT_SECRET=${JWT_SECRET}

GLOBAL_RATE_LIMIT_PER_MINUTE=120
EOF
    chmod 600 "${APP_DIR}/.env"
    mkdir -p "${APP_DIR}/data"
    echo -e "${GREEN}.env created securely.${NC}"

    # Build binary
    echo -e "\n${BLUE}[5/7] Building Go application binary...${NC}"
    cd "${APP_DIR}"
    mkdir -p "${APP_DIR}/bin"
    go mod tidy
    CGO_ENABLED=0 go build -ldflags="-s -w" -o "${APP_DIR}/bin/vdl_mail_gateway" ./cmd/server
    echo -e "${GREEN}Binary compiled successfully: ${APP_DIR}/bin/vdl_mail_gateway${NC}"

    # Configure Firewall
    echo -e "\n${BLUE}[6/7] Configuring UFW Firewall...${NC}"
    if ufw status | grep -q "Status: active"; then
        echo -e "${YELLOW}UFW is active. Opening ports ${HTTP_PORT}, ${SMTP_PORT}, ${SMTP_TLS_PORT}...${NC}"
        ufw allow "${HTTP_PORT}/tcp" comment "VDL Gateway HTTP" || true
        ufw allow "${SMTP_PORT}/tcp" comment "VDL Gateway SMTP Inbound" || true
        ufw allow "${SMTP_TLS_PORT}/tcp" comment "VDL Gateway SMTP TLS" || true
    else
        echo -e "${YELLOW}UFW is inactive or not enabled. Skipping port opening.${NC}"
    fi

    # Create systemd service
    echo -e "\n${BLUE}[7/7] Registering systemd service (${SERVICE_NAME})...${NC}"
    cat <<EOF > "${SERVICE_FILE}"
[Unit]
Description=VDL Email Gateway Service
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/bin/vdl_mail_gateway
Restart=always
RestartSec=5
LimitNOFILE=65535
EnvironmentFile=-${APP_DIR}/.env

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}"
    systemctl restart "${SERVICE_NAME}"

    sleep 1

    SERVER_IP=$(curl -s https://api.ipify.org || hostname -I | awk '{print $1}')
    echo -e "\n${GREEN}======================================================${NC}"
    echo -e "${GREEN}      VDL Email Gateway Installed Successfully!       ${NC}"
    echo -e "${GREEN}======================================================${NC}"
    echo -e "Web Dashboard URL:  ${CYAN}http://${SERVER_IP}:${HTTP_PORT}${NC}"
    echo -e "Admin Username:     ${YELLOW}${ADMIN_USER}${NC}"
    echo -e "Admin Password:     ${YELLOW}${ADMIN_PASS}${NC}"
    echo -e "------------------------------------------------------"
    echo -e "Inbound SMTP Port:  ${CYAN}${SMTP_PORT}${NC} (Plain & STARTTLS)"
    echo -e "Inbound SMTP SSL:   ${CYAN}${SMTP_TLS_PORT}${NC} (Direct Implicit TLS)"
    echo -e "Service Status:     $(systemctl is-active ${SERVICE_NAME})"
    echo -e "======================================================\n"
}

# ------------------------------------------------------------------------------
# ACTION: UNINSTALL
# ------------------------------------------------------------------------------
do_uninstall() {
    check_root
    echo -e "${RED}======================================================${NC}"
    echo -e "${RED}       Uninstalling VDL Email Gateway Service         ${NC}"
    echo -e "${RED}======================================================${NC}"
    read -p "Are you sure you want to completely uninstall VDL Email Gateway? (y/N): " CONFIRM
    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}Uninstall cancelled.${NC}"
        exit 0
    fi

    echo -e "${BLUE}Stopping and disabling service...${NC}"
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true

    if [[ -f "${SERVICE_FILE}" ]]; then
        rm -f "${SERVICE_FILE}"
        systemctl daemon-reload
        echo -e "${GREEN}Removed systemd unit: ${SERVICE_FILE}${NC}"
    fi

    read -p "Do you also want to remove compiled binaries and SQLite database data? (y/N): " REMOVE_DATA
    if [[ "$REMOVE_DATA" =~ ^[Yy]$ ]]; then
        rm -rf "${APP_DIR}/bin"
        rm -rf "${APP_DIR}/data"
        rm -f "${APP_DIR}/.env"
        echo -e "${GREEN}Removed bin/, data/, and .env${NC}"
    fi

    echo -e "\n${GREEN}[SUCCESS] VDL Email Gateway has been uninstalled.${NC}\n"
}

# ------------------------------------------------------------------------------
# ACTION: SERVICE CONTROLS
# ------------------------------------------------------------------------------
do_start() {
    check_root
    echo -e "${BLUE}Starting ${SERVICE_NAME}...${NC}"
    systemctl start "${SERVICE_NAME}"
    echo -e "${GREEN}Started.${NC}"
    systemctl status "${SERVICE_NAME}" --no-pager
}

do_stop() {
    check_root
    echo -e "${BLUE}Stopping ${SERVICE_NAME}...${NC}"
    systemctl stop "${SERVICE_NAME}"
    echo -e "${GREEN}Stopped.${NC}"
}

do_restart() {
    check_root
    echo -e "${BLUE}Restarting ${SERVICE_NAME}...${NC}"
    systemctl restart "${SERVICE_NAME}"
    echo -e "${GREEN}Restarted.${NC}"
    systemctl status "${SERVICE_NAME}" --no-pager
}

do_status() {
    systemctl status "${SERVICE_NAME}" --no-pager
}

# ------------------------------------------------------------------------------
# MAIN ENTRY
# ------------------------------------------------------------------------------
case "$1" in
    install)
        do_install
        ;;
    uninstall)
        do_uninstall
        ;;
    start)
        do_start
        ;;
    stop)
        do_stop
        ;;
    restart)
        do_restart
        ;;
    status)
        do_status
        ;;
    *)
        echo -e "${CYAN}VDL Email Gateway Manager${NC}"
        echo -e "Usage: $0 {install|uninstall|start|stop|restart|status}"
        exit 1
        ;;
esac
