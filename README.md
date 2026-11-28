# VDL Email Gateway

An ultra-lightweight, multi-account **Email Gateway & SMTP Relay** service with audit history and **Zero-Knowledge Client-Keyed Encryption**, designed for Linux / Ubuntu.

VDL Email Gateway securely bridges your internal applications (web apps, microservices, CMS, notification bots) with real upstream SMTP providers (Google Workspace, SendGrid, Amazon SES, Zimbra, Postfix, etc.).

---

## 🛡️ Core Innovation: Zero-Knowledge Architecture (No Plaintext Passwords)

Unlike traditional email relays and mail servers that store master SMTP credentials in plain text or reversible server-side encryption, **VDL Email Gateway implements a Zero-Knowledge, Client-Keyed Cryptographic Architecture**:

```
                       [Client Application / Service]
                                      │
              Sends App Password (SMTP) OR API Key (REST API)
                                      ▼
                   ┌──────────────────────────────────────┐
                   │        VDL EMAIL GATEWAY (RAM)       │
                   │                                      │
                   │ 1. Look up AES-256-GCM Ciphertext    │
                   │ 2. Decrypt Master SMTP Password      │
                   │    (Using Client Secret as Key)      │
                   │ 3. Check SHA-256 Integrity Hash      │
                   │ 4. Cache Decrypted Secret in RAM     │
                   │    (2-Minute TTL for High Throughput)│
                   └──────────────────┬───────────────────┘
                                      │
             ┌────────────────────────┴────────────────────────┐
             ▼                                                 ▼
[Upstream Outbound SMTP]                              [SQLite Database]
- Relayed securely                                  - ZERO Plaintext Passwords!
- Authenticated with real master secret             - ZERO Server Decryption Keys!
                                                    - Only SHA-256 Verification Hashes
                                                    - Client-Encrypted Ciphertexts
```

### Why this is a game-changer:
1. **Server Database Compromise Immunity**:
   - If your server, disk, or SQLite database is leaked or stolen, the attacker **CANNOT recover your master SMTP password**.
   - The server **does not store** any decryption keys or plaintext passwords.
2. **Client-Keyed Envelope Encryption (UDK)**:
   - Built on standard **Envelope Encryption**: An Upstream Data Key (UDK, 256-bit AES-GCM) encrypts the master SMTP password, and each App Password / API Key encrypts the UDK.
   - **Seamless Master Password Rotation**: When you change your master SMTP password on the upstream server, you can re-encrypt it using your old password or any active App Password. **All existing App Passwords and API Keys continue to work with ZERO downtime and ZERO client reconfiguration!**
3. **High-Throughput In-Memory RAM Cache (2-Minute TTL)**:
   - For bulk mailings (e.g. 10,000 emails in a batch), the gateway caches the verified decrypted secret in thread-safe RAM for **2 minutes**.
   - This eliminates repetitive cryptographic overhead while guaranteeing that memory is purged after inactivity.
4. **Isolated Virtual App Passwords**:
   - Create separate virtual credentials for CRM, Billing, Blog, or Notification systems.
   - Revoke, disable, or edit display names and signatures for any individual service with a single click without changing the master password.

---

## ✨ Key Features

- **Zero-Knowledge Security**: Server stores neither the master SMTP password nor the App Passwords in plaintext.
- **Ultra-Lightweight**: Built with Go, uses **~20 MB RAM**, single binary, zero external runtime dependencies.
- **Embedded Database**: Uses pure Go SQLite (WAL mode). No MySQL or PostgreSQL server needed.
- **Dual Inbound Channels**:
  - **Inbound SMTP Server**:
    - **Port `587`** (Default): **RFC 6409 Standard Submission** (Plain text & **STARTTLS**). Recommended for WordPress, Laravel, Symfony, etc.
    - **Port `465`**: **RFC 8314 SMTPS** (Direct / Implicit **SSL/TLS**). Automatically initialized with your domain certificate or self-signed fallback.
    - **Port `2525`**: **Alternative Submission Port** (Plain text & **STARTTLS**). Ideal if your hosting provider or local ISP restricts port 587.
    - Full support for `PLAIN` and `LOGIN` authentication mechanisms.
  - **REST API**: `POST /api/v1/send` with Bearer API Key authentication.
- **Multi-Account & Virtual App Credentials**:
  - Manage multiple upstream SMTP accounts simultaneously.
  - Create multiple virtual App Passwords and API Keys under any upstream account.
  - **Custom From Name**: Auto-injects or overrides sender display name per App Credential.
  - **Automatic Email Signature**: Automatically appends custom signatures/disclaimers to outgoing plaintext and HTML emails.
  - **Allowed Sender Filter**: Restrict credentials to specific emails (e.g. `billing@yourdomain.com`) or domain wildcards (`@yourdomain.com`).
  - **In-Place Credential Editing**: Update app names, sender display names, signatures, and filters at any time without recreating credentials.
- **Comprehensive Email Audit Logs**:
  - Records timestamp, protocol (`SMTP` vs `API`), client IP, app name, upstream used, from, to, subject, message ID, and email size.
  - Logs exact upstream response codes or failure error diagnostics.
- **Modern Web Dashboard**:
  - Embedded directly into the Go binary (no Node.js or static web server needed).
  - **Theme Support**: Light & Dark mode (Default: **Light**).
  - **9 Languages**: English, Vietnamese (Tiếng Việt), Japanese (日本語), Chinese (简体中文), Korean (한국어), French (Français), Russian (Русский), Hindi (हिन्दी), and Thai (ภาษาไทย).
  - Ordered workflow: **1. Upstream SMTP Accounts**, **2. App Passwords & API Keys**, **3. Email Audit Logs**.
  - Built-in **"Test Link"** button to verify SMTP credentials.
- **Automated Ubuntu Lifecycle**:
  - Full Ubuntu lifecycle script (`install`, `uninstall`, `start`, `stop`, `restart`, `status`).
  - Automated Let's Encrypt SSL certificate issuance via Certbot or self-signed generation.
  - UFW firewall automation and systemd service registration.
  - One-line update script (`update.sh`).

---

## 🚀 Quick Start on Ubuntu

### 1. Clone the repository
```bash
git clone https://github.com/vdl1928/vdl_mail_gateway.git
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

| Setting | Value | Notes |
| :--- | :--- | :--- |
| **SMTP Host** | Your Gateway Domain or IP (e.g. `smtp.yourdomain.com`) | Must resolve to your server |
| **SMTP Port** | **`587`** (Recommended) or **`465`** or **`2525`** | See Port Guide below |
| **Encryption** | **STARTTLS** (for port `587` or `2525`) / **SSL/TLS** (for port `465`) | Self-signed or Let's Encrypt |
| **Authentication** | `PLAIN` or `LOGIN` | Standard SMTP Auth |
| **Username** | Your generated `app_username` (e.g. `app_crm_system_a1b2`) | Generated in Dashboard |
| **Password** | Your generated `app_password` | Generated in Dashboard |
| **Sender (`From`)** | Allowed sender address configured for this app | Matches Whitelist / Filter |

#### 📡 Port Reference Guide:
- **Port 587 (Standard RFC 6409)**: The internet standard submission port for client-to-relay email sending. Always select **STARTTLS** in your application (WordPress, Laravel, PHPMailer, etc.).
- **Port 465 (SMTPS RFC 8314)**: Direct / Implicit SSL/TLS. The connection is encrypted immediately upon socket connect.
- **Port 2525 (Alternative)**: Alternative plain text / STARTTLS submission port. Useful if standard email ports are restricted on your local network.

> [!NOTE]
> **Firewall Notice**: Make sure ports `587`, `465`, `2525`, and `8080` are allowed both in your local VPS firewall (`ufw`, handled automatically by `deploy.sh`) **AND** in your Cloud Provider's Web Console / Security Group (e.g. Long Vân, Contabo, AWS, DigitalOcean).

### Method 2: Using the REST API

Send a `POST` request to `https://<your-gateway-domain>/api/v1/send` (or `http://<your-ip>:8080/api/v1/send` if testing directly without a domain):

#### Example with cURL:
```bash
curl -X POST https://your-gateway-domain.com/api/v1/send \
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
SMTP_PORT=587            # Standard Submission (STARTTLS)
SMTP_TLS_PORT=465        # Direct SMTPS (Implicit SSL/TLS)
SMTP_ALT_PORT=2525       # Alternative Port (Plain / STARTTLS)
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

## 📄 License

This project is licensed under the [MIT License](LICENSE).
