# VDL Email Gateway

An ultra-lightweight, multi-account **Email Gateway & SMTP Relay** service with audit history, designed for Linux / Ubuntu.

VDL Email Gateway bridges your internal applications (web apps, microservices, CMS, notification bots) with real upstream SMTP providers (Google Workspace, SendGrid, Amazon SES, Zimbra, Postfix, etc.).

---

## 🎯 The Problem It Solves

When multiple apps send emails using a single real SMTP master account:
1. **Security Vulnerability**: Sharing the master SMTP password across multiple apps/servers is dangerous. If one app is compromised, your entire email account is exposed.
2. **Revocation Headache**: Changing the master password requires updating dozens of configuration files across all your services.
3. **No Audit Trail**: Most outbound SMTP servers do not retain a detailed history of what was sent, when, by which application, or whether delivery succeeded.
4. **Lack of Policy Enforcement**: There is no way to restrict which sender addresses (`From`) specific apps are allowed to use.

**VDL Email Gateway** solves this by acting as an intermediary proxy:
- You configure your real SMTP credentials **only once** in the gateway.
- You generate unique **App Passwords** (for SMTP) or **API Keys** (for REST API) for each client application.
- You can revoke, disable, or audit any client application instantly without changing upstream passwords.
- Every email sent is logged with full metadata, sender IP, upstream response, and error diagnostics.

---

## ✨ Features

- **Ultra-Lightweight**: Built with Go, uses **~20 MB RAM**, compiles into a single binary, zero external runtime dependencies.
- **Embedded Database**: Uses pure Go SQLite (WAL mode). No MySQL or PostgreSQL server needed.
- **Dual Inbound Channels**:
  - **Inbound SMTP Server**:
    - Port `2525` / `587`: Supports Plain and **STARTTLS**.
    - Port `465`: Supports **Implicit SSL/TLS**.
    - Supports `PLAIN` and `LOGIN` authentication mechanisms.
  - **REST API**: `POST /api/v1/send` with Bearer API Key authentication.
- **Multi-Account & Virtual App Credentials**:
  - Manage multiple upstream SMTP accounts simultaneously.
  - Create multiple virtual App Passwords and API Keys under any upstream account.
  - Optional sender whitelisting per App Credential (e.g., restrict to `billing@yourdomain.com` or `@yourdomain.com`).
- **Comprehensive Email Audit Logs**:
  - Records timestamp, protocol (`SMTP` vs `API`), client IP, app name, upstream used, from, to, subject, message ID, and email size.
  - Logs exact upstream response codes or failure error diagnostics.
- **Built-in Web Dashboard**:
  - Embedded directly into the Go binary (no Node.js or static web server needed).
  - Search, filter, and inspect email logs.
  - Manage upstream accounts with built-in **"Test Link"** button to verify SMTP credentials.
  - Manage and revoke app credentials with one click.
- **Automated Deployment**:
  - Full Ubuntu lifecycle script (`install`, `uninstall`, `start`, `stop`, `restart`, `status`).
  - Automated Let's Encrypt SSL certificate issuance via Certbot or self-signed generation.
  - UFW firewall automation and systemd service registration.
  - One-line update script (`update.sh`).

---

## 🏗️ Architecture

```
                       [Your Applications / Services]
                                      │
              ┌───────────────────────┴───────────────────────┐
              ▼                                               ▼
       Inbound SMTP Client                             REST API Client
   Port 2525 (Plain / STARTTLS)                   POST /api/v1/send (JSON)
      Port 465 (Direct SSL)                      Header: Authorization: Bearer <API_KEY>
   Auth: App Username + Password
              │                                               │
              └───────────────────────┬───────────────────────┘
                                      ▼
             ┌─────────────────────────────────────────────────┐
             │            VDL EMAIL GATEWAY (Go)               │
             │                                                 │
             │  1. Authenticate Virtual Credential (App / Key) │
             │  2. Validate Sender Whitelist Policy            │
             │  3. Route to matched Upstream SMTP Account      │
             │  4. Relay message to real SMTP Outbound Server  │
             │  5. Record full Audit History into SQLite DB    │
             └────────────────────────┬────────────────────────┘
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
        [Real Upstream SMTP]                     [SQLite Database]
      - Google Workspace, SES,                 - Upstream Accounts
        SendGrid, Zimbra, etc.                 - App Credentials
                                               - Detailed Email Logs
```

---

## 🚀 Quick Start on Ubuntu

### 1. Clone the repository
```bash
git clone https://github.com/vdl/vdl_mail_gateway.git
cd vdl_mail_gateway
```

### 2. Run the automated installer
```bash
sudo ./scripts/deploy.sh install
```

The installer will:
1. Install system prerequisites (`curl`, `git`, `certbot`, `ufw`, `openssl`, and Go >= 1.22).
2. Prompt for your domain name (or use IP/localhost).
3. Optionally obtain a free **Let's Encrypt SSL certificate** (or generate self-signed certs).
4. Prompt for your desired ports and admin credentials (or auto-generate secure passwords).
5. Generate a secure `.env` file (`chmod 600`).
6. Compile the Go binary.
7. Open required ports in the `ufw` firewall.
8. Register and start the `systemd` background service (`vdl-mail-gateway.service`).

At the end of installation, the script displays the **Web Dashboard URL**, **Admin Login**, and **SMTP Ports**.

---

## 🛠️ Management & Service Commands

The `deploy.sh` script manages the entire lifecycle of the service:

| Command | Description |
| :--- | :--- |
| `sudo ./scripts/deploy.sh install` | Interactive setup, dependencies, SSL, build & systemd startup |
| `sudo ./scripts/deploy.sh start` | Start the email gateway service |
| `sudo ./scripts/deploy.sh stop` | Stop the email gateway service |
| `sudo ./scripts/deploy.sh restart` | Restart the service |
| `sudo ./scripts/deploy.sh status` | Check service status and recent logs |
| `sudo ./scripts/deploy.sh uninstall` | Completely stop, disable, and remove the systemd service |

---

## 🔄 Updating to the Latest Version

To pull the latest changes, recompile, and restart with zero hassle:
```bash
sudo ./scripts/update.sh
```

---

## 💻 Sending Emails Through the Gateway

Once you have created an **App Credential** in the Web Dashboard, you can send emails using either **SMTP** or the **REST API**.

### Method 1: Using Standard SMTP (WordPress, Laravel, GitLab, etc.)

Configure your client application with:

| Setting | Value |
| :--- | :--- |
| **SMTP Host** | Your Gateway IP or Domain (e.g. `mail.example.com`) |
| **SMTP Port** | `2525` (Plain or STARTTLS) or `465` (SSL/TLS) |
| **Authentication** | `PLAIN` or `LOGIN` |
| **Username** | Your generated `app_username` (e.g. `app_crm_system_a1b2`) |
| **Password** | Your generated `app_password` |
| **Sender (`From`)** | Allowed sender address configured for this app |

### Method 2: Using the REST API

Send a `POST` request to `http://<your-gateway-ip>:8080/api/v1/send`:

#### Example with cURL:
```bash
curl -X POST http://localhost:8080/api/v1/send \
  -H "Authorization: Bearer vdl_live_your_generated_api_key_here" \
  -H "Content-Type: application/json" \
  -d '{
    "from": "notifications@yourdomain.com",
    "to": ["customer@example.com"],
    "cc": ["manager@yourdomain.com"],
    "subject": "Invoice #54321 Payment Confirmation",
    "text": "Thank you for your business. Your payment of $120.00 was received.",
    "html": "<h2>Payment Confirmation</h2><p>Thank you! Your payment of <strong>$120.00</strong> was received.</p>"
  }'
```

#### API Request Body Schema:
```json
{
  "from": "sender@domain.com",
  "to": ["recipient1@example.com", "recipient2@example.com"],
  "cc": ["optional-cc@example.com"],
  "bcc": ["optional-bcc@example.com"],
  "reply_to": "support@domain.com",
  "subject": "Email Subject",
  "text": "Plain text body",
  "html": "<p>HTML body</p>",
  "headers": {
    "X-Custom-Header": "Value"
  },
  "attachments": [
    {
      "filename": "document.pdf",
      "content_type": "application/pdf",
      "base64_data": "JVBERi0xLjQKJ..."
    }
  ]
}
```

#### API Response:
```json
{
  "success": true,
  "message_id": "<a1b2c3d4-e5f6-7890-abcd-1234567890ab@vdl-gateway>",
  "upstream_response": "250 OK queued by upstream"
}
```

---

## ⚙️ Configuration Reference (`.env`)

The configuration file is located at `.env` in the root directory:

```ini
# Network Binding
HOST=0.0.0.0
HTTP_PORT=8080

# Inbound SMTP Ports
SMTP_PORT=2525
SMTP_TLS_PORT=465
SMTP_DOMAIN=mail.example.com

# TLS Certificates (for STARTTLS and port 465)
TLS_CERT_FILE=certs/fullchain.pem
TLS_KEY_FILE=certs/privkey.pem
SMTP_ALLOW_INSECURE_AUTH=true

# Database Path (SQLite)
DB_PATH=data/gateway.db

# Admin Dashboard
ADMIN_USER=admin
ADMIN_PASSWORD=your_strong_password
JWT_SECRET=your_32_byte_secret_key

# Limits
GLOBAL_RATE_LIMIT_PER_MINUTE=120
```

> **Security Note**: The repository `.gitignore` is pre-configured to strictly ignore `.env`, `data/`, `certs/`, `*.db`, and binaries. Never commit real credentials to Git.

---

## 🛡️ Security Best Practices

1. **Keep Master Upstream Passwords Secret**: Never input your real master SMTP password into client apps. Input it only in the VDL Gateway Admin dashboard.
2. **Restrict Senders**: Use the `Allowed Sender Whitelist` feature for each App Credential (e.g. limit your CRM app to `crm@company.com`).
3. **Instant Revocation**: If a client application is compromised, simply click **"Disable"** or **"Delete"** in the Web Dashboard. The client is immediately blocked without needing to rotate your upstream SMTP credentials.
4. **Use TLS**: When deploying to production on the public internet, ensure port 465 or STARTTLS is protected with a valid Let's Encrypt certificate.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
