package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/vdl/vdl_mail_gateway/internal/crypto"
	"github.com/vdl/vdl_mail_gateway/internal/model"
	"github.com/vdl/vdl_mail_gateway/internal/smtpout"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
)

type SendHandler struct {
	db *storage.DB
}

func NewSendHandler(db *storage.DB) *SendHandler {
	return &SendHandler{db: db}
}

func (h *SendHandler) HandleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	cred, ok := r.Context().Value(AppContextKey).(*model.AppCredential)
	if !ok || cred == nil {
		http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}

	// Extract API key from header
	apiKey := ""
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		apiKey = strings.TrimPrefix(authHeader, "Bearer ")
	} else if key := r.Header.Get("X-API-Key"); key != "" {
		apiKey = key
	}

	var req model.SendEmailRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid JSON body: " + err.Error()})
		return
	}

	if len(req.To) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Field 'to' must contain at least one recipient"})
		return
	}

	upstream, err := h.db.GetUpstreamAccountByID(cred.UpstreamAccountID)
	if err != nil || upstream == nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Upstream SMTP account not found"})
		return
	}

	if !upstream.IsActive {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Upstream SMTP account is deactivated"})
		return
	}

	// Zero-Knowledge authentication & decryption
	if upstream.IsZeroKnowledge {
		masterPwd, found := crypto.GetCache().Get(cred.ID, "api")
		if !found {
			decrypted, err := crypto.ResolveMasterPassword(
				upstream.IsZeroKnowledge,
				upstream.Password,
				upstream.PasswordHash,
				upstream.EncryptedPassword,
				cred.EncryptedSMTPPasswordAPI,
				apiKey,
			)
			if err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid API key decryption: " + err.Error()})
				return
			}
			masterPwd = decrypted
			crypto.GetCache().Set(cred.ID, "api", masterPwd, 2*time.Minute)
		}
		transientUpstream := *upstream
		transientUpstream.Password = masterPwd
		upstream = &transientUpstream
	}

	sender := req.From
	if sender == "" {
		sender = upstream.DefaultFrom
	}
	if sender == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Field 'from' is required when no default is set"})
		return
	}

	// Enforce From Name from App Credential if configured
	if cred.FromName != "" {
		sender = fmt.Sprintf("\"%s\" <%s>", cred.FromName, strings.Trim(sender, "<> "))
	}
	req.From = sender

	// Append Signature from App Credential if configured
	if cred.Signature != "" {
		if req.Text != "" {
			req.Text = req.Text + "\n\n-- \n" + cred.Signature
		}
		if req.HTML != "" {
			req.HTML = req.HTML + "<br><br><div class=\"vdl-signature\">-- <br>" + strings.ReplaceAll(cred.Signature, "\n", "<br>") + "</div>"
		}
	}

	// Allowed from check
	if cred.AllowedFrom != "" {
		allowedList := strings.Split(cred.AllowedFrom, ",")
		matched := false
		trimmedFrom := strings.ToLower(strings.TrimSpace(sender))
		for _, allowed := range allowedList {
			allowed = strings.ToLower(strings.TrimSpace(allowed))
			if allowed == "" {
				continue
			}
			if allowed == trimmedFrom || (strings.HasPrefix(allowed, "@") && strings.HasSuffix(trimmedFrom, allowed)) {
				matched = true
				break
			}
		}
		if !matched {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("Sender <%s> is not allowed for this API key", sender)})
			return
		}
	}

	// Build MIME payload
	mimeBytes, messageID, err := BuildMIMEMessage(&req)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Failed to compose email MIME: " + err.Error()})
		return
	}

	// Client IP
	clientIP := ""
	if forward := r.Header.Get("X-Forwarded-For"); forward != "" {
		clientIP = strings.Split(forward, ",")[0]
	} else if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	} else {
		clientIP = r.RemoteAddr
	}

	// Collect all recipients
	allRecipients := append([]string{}, req.To...)
	allRecipients = append(allRecipients, req.Cc...)
	allRecipients = append(allRecipients, req.Bcc...)

	// Outbound send
	upstreamResp, sendErr := smtpout.SendRawMail(upstream, sender, allRecipients, bytes.NewReader(mimeBytes))

	status := "SUCCESS"
	errMsg := ""
	if sendErr != nil {
		status = "FAILED"
		errMsg = sendErr.Error()
	}

	// Update last used
	_ = h.db.UpdateAppLastUsed(cred.ID)

	// Save audit log
	subj := req.Subject
	if strings.Contains(subj, "=?") {
		if decoded, err := (&mime.WordDecoder{}).DecodeHeader(subj); err == nil {
			subj = decoded
		}
	}

	emailLog := &model.EmailLog{
		UpstreamAccountID:   upstream.ID,
		UpstreamAccountName: upstream.Name,
		AppCredentialID:     cred.ID,
		AppCredentialName:   cred.Name,
		Protocol:            "API",
		ClientIP:            clientIP,
		FromAddress:         sender,
		ToAddresses:         strings.Join(req.To, ", "),
		Subject:             subj,
		BodyText:            req.Text,
		BodyHTML:            req.HTML,
		Status:              status,
		ErrorMessage:        errMsg,
		UpstreamResponse:    upstreamResp,
		MessageID:           messageID,
		SizeBytes:           int64(len(mimeBytes)),
		CreatedAt:           time.Now(),
	}
	_ = h.db.CreateEmailLog(emailLog)

	w.Header().Set("Content-Type", "application/json")
	if sendErr != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success":    false,
			"error":      sendErr.Error(),
			"message_id": messageID,
		})
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":           true,
		"message_id":        messageID,
		"upstream_response": upstreamResp,
	})
}
