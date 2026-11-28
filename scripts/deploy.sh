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

    # Parse CLI flags if provided (e.g. ./deploy.sh install --domain xyz.com)
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --domain)
                DOMAIN_NAME="$2"
                shift 2
                ;;
            --email)
                LE_EMAIL="$2"
                shift 2
                ;;
            --http-port)
                HTTP_PORT="$2"
                shift 2
                ;;
            --smtp-port)
                SMTP_PORT="$2"
                shift 2
                ;;
            --smtp-tls-port)
                SMTP_TLS_PORT="$2"
                shift 2
                ;;
            --admin-user)
                ADMIN_USER="$2"
                shift 2
                ;;
            --admin-pass)
                ADMIN_PASS="$2"
                shift 2
                ;;
            --nginx)
                ENABLE_NGINX="true"
                shift
                ;;
            --no-nginx)
                ENABLE_NGINX="false"
                shift
                ;;
            --non-interactive|-y)
                NON_INTERACTIVE="true"
                shift
                ;;
            *)
                shift
                ;;
        esac
    done

    echo -e "\n${BLUE}[1/7] Updating apt & installing system dependencies...${NC}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y curl git ufw certbot openssl build-essential

    # Ensure Go >= 1.22 is installed
    echo -e "\n${BLUE}[2/7] Checking Go environment...${NC}"
    export PATH=$PATH:/usr/local/go/bin
    if ! command -v go &>/dev/null; then
        if [[ -x "/usr/local/go/bin/go" ]]; then
            ln -sf /usr/local/go/bin/go /usr/local/bin/go
            ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
        else
            echo -e "${YELLOW}Go is not installed. Installing Go 1.22.8...${NC}"
            GO_TARBALL="go1.22.8.linux-amd64.tar.gz"
            curl -sSLO "https://go.dev/dl/${GO_TARBALL}"
            rm -rf /usr/local/go && tar -C /usr/local -xzf "${GO_TARBALL}"
            rm -f "${GO_TARBALL}"
            ln -sf /usr/local/go/bin/go /usr/local/bin/go
            ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
            echo "export PATH=\$PATH:/usr/local/go/bin" >> /etc/profile
        fi
    fi
    export PATH=$PATH:/usr/local/go/bin
    echo -e "${GREEN}Go version: $(go version)${NC}"

    # Determine if running interactively
    IS_TTY=false
    if [[ -t 0 ]] && [[ "$NON_INTERACTIVE" != "true" ]]; then
        IS_TTY=true
    fi

    echo -e "\n${BLUE}[3/7] Gateway Configuration Setup${NC}"

    # Domain
    if [[ -z "$DOMAIN_NAME" ]]; then
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Domain Name (e.g. mail.example.com) [Press ENTER for localhost / IP]: " INPUT_DOMAIN
            DOMAIN_NAME=${INPUT_DOMAIN:-localhost}
        else
            DOMAIN_NAME="localhost"
        fi
    fi
    echo -e "Domain configured: ${GREEN}${DOMAIN_NAME}${NC}"

    # SSL Certificate
    TLS_CERT="certs/fullchain.pem"
    TLS_KEY="certs/privkey.pem"
    mkdir -p "${APP_DIR}/certs"

    # Check if Let's Encrypt cert already exists for this domain
    if [[ -f "/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem" ]]; then
        echo -e "${GREEN}Existing Let's Encrypt certificate found for ${DOMAIN_NAME}.${NC}"
        TLS_CERT="/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem"
        TLS_KEY="/etc/letsencrypt/live/${DOMAIN_NAME}/privkey.pem"
    elif [[ "$DOMAIN_NAME" != "localhost" && "$DOMAIN_NAME" != "127.0.0.1" ]]; then
        OBTAIN_LE=false
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Do you want to obtain a free Let's Encrypt SSL certificate for '${DOMAIN_NAME}'? (Y/n): " USE_LETSENCRYPT
            if [[ ! "$USE_LETSENCRYPT" =~ ^[Nn]$ ]]; then
                OBTAIN_LE=true
                read -p "Enter contact email for Let's Encrypt notifications: " LE_EMAIL
            fi
        else
            OBTAIN_LE=true
        fi

        if [[ "$OBTAIN_LE" == "true" ]]; then
            LE_EMAIL=${LE_EMAIL:-admin@${DOMAIN_NAME}}
            echo -e "${YELLOW}Attempting to obtain Let's Encrypt certificate for ${DOMAIN_NAME}...${NC}"

            # Check if web server (e.g. Nginx/Apache) is running on port 80
            if ss -tlpn | grep -q ':80 '; then
                # Port 80 in use, try webroot
                WEBROOT=""
                if [[ -d "/var/www/letsencrypt" ]]; then
                    WEBROOT="/var/www/letsencrypt"
                elif [[ -d "/var/www/html" ]]; then
                    WEBROOT="/var/www/html"
                else
                    mkdir -p /var/www/letsencrypt
                    WEBROOT="/var/www/letsencrypt"
                fi

                echo -e "${YELLOW}Port 80 is occupied. Using webroot: ${WEBROOT}...${NC}"
                certbot certonly --webroot -w "${WEBROOT}" -d "${DOMAIN_NAME}" \
                    --non-interactive --agree-tos -m "${LE_EMAIL}" --keep-until-expiring || {
                    echo -e "${YELLOW}Webroot challenge failed, attempting certbot with nginx plugin...${NC}"
                    certbot certonly --nginx -d "${DOMAIN_NAME}" --non-interactive --agree-tos -m "${LE_EMAIL}" --keep-until-expiring || true
                }
            else
                # Port 80 is free, use standalone
                echo -e "${YELLOW}Port 80 is free. Running certbot standalone...${NC}"
                certbot certonly --standalone -d "${DOMAIN_NAME}" \
                    --non-interactive --agree-tos -m "${LE_EMAIL}" --preferred-challenges http || true
            fi

            if [[ -f "/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem" ]]; then
                TLS_CERT="/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem"
                TLS_KEY="/etc/letsencrypt/live/${DOMAIN_NAME}/privkey.pem"
                echo -e "${GREEN}Let's Encrypt certificate obtained successfully.${NC}"
            else
                echo -e "${YELLOW}Could not obtain Let's Encrypt cert automatically. Falling back to self-signed cert...${NC}"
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
    if [[ -z "$HTTP_PORT" ]]; then
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Web Dashboard / API Port [default: 8080]: " INPUT_HTTP_PORT
            HTTP_PORT=${INPUT_HTTP_PORT:-8080}
        else
            HTTP_PORT=8080
        fi
    fi

    if [[ -z "$SMTP_PORT" ]]; then
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Inbound SMTP Port (STARTTLS / Plain) [default: 587]: " INPUT_SMTP_PORT
            SMTP_PORT=${INPUT_SMTP_PORT:-587}
        else
            SMTP_PORT=587
        fi
    fi

    if [[ -z "$SMTP_TLS_PORT" ]]; then
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Inbound SMTP SSL/TLS Port (Implicit 465) [default: 465]: " INPUT_SMTP_TLS_PORT
            SMTP_TLS_PORT=${INPUT_SMTP_TLS_PORT:-465}
        else
            SMTP_TLS_PORT=465
        fi
    fi

    # Admin Credentials
    if [[ -z "$ADMIN_USER" ]]; then
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Admin Dashboard Username [default: admin]: " INPUT_ADMIN_USER
            ADMIN_USER=${INPUT_ADMIN_USER:-admin}
        else
            ADMIN_USER=admin
        fi
    fi

    if [[ -z "$ADMIN_PASS" ]]; then
        DEFAULT_ADMIN_PASS=$(openssl rand -base64 12 | tr -dc 'a-zA-Z0-9' | head -c 12)
        if [[ "$IS_TTY" == "true" ]]; then
            read -p "Enter Admin Password [press Enter to auto-generate: ${DEFAULT_ADMIN_PASS}]: " INPUT_ADMIN_PASS
            ADMIN_PASS=${INPUT_ADMIN_PASS:-$DEFAULT_ADMIN_PASS}
        else
            ADMIN_PASS=$DEFAULT_ADMIN_PASS
        fi
    fi

    JWT_SECRET=$(openssl rand -hex 32)

    # Nginx Reverse Proxy Setup (if Nginx is installed & active)
    NGINX_CONFIGURED=false
    if [[ "$ENABLE_NGINX" != "false" ]] && systemctl is-active --quiet nginx 2>/dev/null; then
        echo -e "\n${BLUE}[Nginx] Configuring Nginx reverse proxy for ${DOMAIN_NAME}...${NC}"
        NGINX_CONF="/etc/nginx/conf.d/vdl_mail_gateway_${DOMAIN_NAME}.conf"
        
        # Check if cert is available for HTTPS proxy
        if [[ -f "/etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem" ]]; then
            cat <<EOF > "${NGINX_CONF}"
# Auto-generated Nginx proxy for VDL Email Gateway
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN_NAME};
    server_tokens off;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/letsencrypt;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name ${DOMAIN_NAME};
    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/${DOMAIN_NAME}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN_NAME}/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 25M;

    location / {
        proxy_pass http://127.0.0.1:${HTTP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
    }
}
EOF
        else
            cat <<EOF > "${NGINX_CONF}"
# Auto-generated Nginx HTTP proxy for VDL Email Gateway
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN_NAME};
    server_tokens off;

    client_max_body_size 25M;

    location / {
        proxy_pass http://127.0.0.1:${HTTP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
    }
}
EOF
        fi

        if nginx -t &>/dev/null; then
            systemctl reload nginx
            NGINX_CONFIGURED=true
            echo -e "${GREEN}Nginx configured and reloaded.${NC}"
        else
            echo -e "${RED}Nginx test failed. Removing generated config: ${NGINX_CONF}${NC}"
            rm -f "${NGINX_CONF}"
        fi
    fi

    # Write .env
    echo -e "\n${BLUE}[4/7] Generating configuration (.env)...${NC}"
    BIND_HOST="0.0.0.0"
    cat <<EOF > "${APP_DIR}/.env"
# Auto-generated by deploy.sh on $(date)
HOST=${BIND_HOST}
HTTP_PORT=${HTTP_PORT}
SMTP_PORT=${SMTP_PORT}
SMTP_ALT_PORT=2525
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
    CGO_ENABLED=0 go build -ldflags "-s -w" -o "${APP_DIR}/bin/vdl_mail_gateway" ./cmd/server
    echo -e "${GREEN}Binary compiled successfully: ${APP_DIR}/bin/vdl_mail_gateway${NC}"

    # Configure Firewall
    echo -e "\n${BLUE}[6/7] Configuring UFW Firewall...${NC}"
    ufw allow 587/tcp comment "VDL Gateway SMTP 587 (Submission)" 2>/dev/null || true
    ufw allow 465/tcp comment "VDL Gateway SMTPS 465 (SSL/TLS)" 2>/dev/null || true
    ufw allow 2525/tcp comment "VDL Gateway SMTP 2525 (Alternative)" 2>/dev/null || true
    if [[ -n "$SMTP_PORT" && "$SMTP_PORT" != "587" && "$SMTP_PORT" != "465" && "$SMTP_PORT" != "2525" ]]; then
        ufw allow "${SMTP_PORT}/tcp" comment "VDL Gateway Custom SMTP" 2>/dev/null || true
    fi
    if [[ "$NGINX_CONFIGURED" != "true" ]]; then
        ufw allow "${HTTP_PORT}/tcp" comment "VDL Gateway HTTP" 2>/dev/null || true
    else
        ufw allow 80/tcp comment "Nginx HTTP" 2>/dev/null || true
        ufw allow 443/tcp comment "Nginx HTTPS" 2>/dev/null || true
    fi
    echo -e "${GREEN}Firewall rules configured for ports 587, 465, 2525.${NC}"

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
    if [[ "$NGINX_CONFIGURED" == "true" ]]; then
        echo -e "Web Dashboard URL:  ${CYAN}https://${DOMAIN_NAME}${NC}"
    else
        echo -e "Web Dashboard URL:  ${CYAN}http://${DOMAIN_NAME}:${HTTP_PORT}${NC}"
    fi
    echo -e "Direct HTTP URL:    ${CYAN}http://${SERVER_IP}:${HTTP_PORT}${NC}"
    echo -e "Admin Username:     ${YELLOW}${ADMIN_USER}${NC}"
    echo -e "Admin Password:     ${YELLOW}${ADMIN_PASS}${NC}"
    echo -e "------------------------------------------------------"
    echo -e "Inbound SMTP Host:  ${CYAN}${DOMAIN_NAME}${NC}"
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
        shift
        do_install "$@"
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
