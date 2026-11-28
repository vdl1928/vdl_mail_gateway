package model

import "time"

// UpstreamAccount represents a real outbound SMTP account
type UpstreamAccount struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Username    string    `json:"username"`
	Password    string    `json:"password,omitempty"`
	Encryption  string    `json:"encryption"` // "TLS", "STARTTLS", "NONE"
	DefaultFrom string    `json:"default_from"`
	IsActive    bool      `json:"is_active"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AppCredential represents an application-specific credential (App Password & API Key)
type AppCredential struct {
	ID                  int64      `json:"id"`
	UpstreamAccountID   int64      `json:"upstream_account_id"`
	UpstreamAccountName string     `json:"upstream_account_name,omitempty"`
	Name                string     `json:"name"`
	AppUsername         string     `json:"app_username"`
	AppPassword         string     `json:"app_password"` // generated app password
	APIKey              string     `json:"api_key"`      // generated API token (e.g. vdl_live_...)
	AllowedFrom         string     `json:"allowed_from"` // optional whitelist: comma-separated or regex
	IsActive            bool       `json:"is_active"`
	CreatedAt           time.Time  `json:"created_at"`
	LastUsedAt          *time.Time `json:"last_used_at,omitempty"`
}

// EmailLog records every dispatched email
type EmailLog struct {
	ID                  int64     `json:"id"`
	UpstreamAccountID   int64     `json:"upstream_account_id"`
	UpstreamAccountName string    `json:"upstream_account_name"`
	AppCredentialID     int64     `json:"app_credential_id"`
	AppCredentialName   string    `json:"app_credential_name"`
	Protocol            string    `json:"protocol"` // "SMTP" or "API"
	ClientIP            string    `json:"client_ip"`
	FromAddress         string    `json:"from_address"`
	ToAddresses         string    `json:"to_addresses"`
	Subject             string    `json:"subject"`
	Status              string    `json:"status"` // "SUCCESS" or "FAILED"
	ErrorMessage        string    `json:"error_message,omitempty"`
	UpstreamResponse    string    `json:"upstream_response,omitempty"`
	MessageID           string    `json:"message_id,omitempty"`
	SizeBytes           int64     `json:"size_bytes"`
	CreatedAt           time.Time `json:"created_at"`
}

// SendEmailRequest represents payload for REST API POST /api/v1/send
type SendEmailRequest struct {
	From        string             `json:"from"`
	To          []string           `json:"to"`
	Cc          []string           `json:"cc,omitempty"`
	Bcc         []string           `json:"bcc,omitempty"`
	ReplyTo     string             `json:"reply_to,omitempty"`
	Subject     string             `json:"subject"`
	Text        string             `json:"text,omitempty"`
	HTML        string             `json:"html,omitempty"`
	Headers     map[string]string  `json:"headers,omitempty"`
	Attachments []EmailAttachment  `json:"attachments,omitempty"`
}

type EmailAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	Base64Data  string `json:"base64_data"`
}

type StatsSummary struct {
	TotalEmails     int64 `json:"total_emails"`
	SuccessEmails   int64 `json:"success_emails"`
	FailedEmails    int64 `json:"failed_emails"`
	ActiveApps      int64 `json:"active_apps"`
	ActiveUpstreams int64 `json:"active_upstreams"`
}
