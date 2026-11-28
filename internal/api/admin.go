package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vdl/vdl_mail_gateway/internal/config"
	"github.com/vdl/vdl_mail_gateway/internal/model"
	"github.com/vdl/vdl_mail_gateway/internal/smtpout"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
)

type AdminHandler struct {
	db  *storage.DB
	cfg *config.Config
}

func NewAdminHandler(db *storage.DB, cfg *config.Config) *AdminHandler {
	return &AdminHandler{db: db, cfg: cfg}
}

func generateSecureToken(prefix string, byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Login
func (h *AdminHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"Invalid request"}`, http.StatusBadRequest)
		return
	}

	if req.Username != h.cfg.AdminUser || req.Password != h.cfg.AdminPassword {
		http.Error(w, `{"error":"Invalid username or password"}`, http.StatusUnauthorized)
		return
	}

	token, err := GenerateAdminToken(req.Username, h.cfg)
	if err != nil {
		http.Error(w, `{"error":"Failed to generate token"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"token": token,
	})
}

// Stats
func (h *AdminHandler) HandleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.db.GetStats()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stats)
}

// Upstreams
func (h *AdminHandler) HandleUpstreams(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		list, err := h.db.GetUpstreamAccounts()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Mask passwords before returning
		for _, item := range list {
			item.Password = "********"
		}
		_ = json.NewEncoder(w).Encode(list)

	case http.MethodPost:
		var acc model.UpstreamAccount
		if err := json.NewDecoder(r.Body).Decode(&acc); err != nil {
			http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
			return
		}
		if acc.Name == "" || acc.Host == "" || acc.Port == 0 {
			http.Error(w, `{"error":"Missing required fields: name, host, port"}`, http.StatusBadRequest)
			return
		}
		if acc.Encryption == "" {
			if acc.Port == 465 {
				acc.Encryption = "TLS"
			} else {
				acc.Encryption = "STARTTLS"
			}
		}
		if err := h.db.CreateUpstreamAccount(&acc); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		acc.Password = "********"
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(acc)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) HandleUpstreamByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/admin/upstreams/")
	isTest := strings.HasSuffix(idStr, "/test")
	if isTest {
		idStr = strings.TrimSuffix(idStr, "/test")
	}

	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, `{"error":"Invalid ID"}`, http.StatusBadRequest)
		return
	}

	existing, err := h.db.GetUpstreamAccountByID(id)
	if err != nil || existing == nil {
		http.Error(w, `{"error":"Upstream account not found"}`, http.StatusNotFound)
		return
	}

	if isTest && r.Method == http.MethodPost {
		if err := smtpout.TestConnection(existing); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   err.Error(),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "Connection and authentication succeeded!",
		})
		return
	}

	switch r.Method {
	case http.MethodGet:
		existing.Password = "********"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(existing)

	case http.MethodPut:
		var updated model.UpstreamAccount
		if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
			http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
			return
		}
		updated.ID = id
		// If password is blank or masked, keep existing
		if updated.Password == "" || updated.Password == "********" {
			updated.Password = existing.Password
		}
		if err := h.db.UpdateUpstreamAccount(&updated); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		updated.Password = "********"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updated)

	case http.MethodDelete:
		if err := h.db.DeleteUpstreamAccount(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Deleted successfully"})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// App Credentials
func (h *AdminHandler) HandleApps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		list, err := h.db.GetAppCredentials()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(list)

	case http.MethodPost:
		var app model.AppCredential
		if err := json.NewDecoder(r.Body).Decode(&app); err != nil {
			http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
			return
		}
		if app.Name == "" || app.UpstreamAccountID == 0 {
			http.Error(w, `{"error":"Missing required fields: name, upstream_account_id"}`, http.StatusBadRequest)
			return
		}
		// Auto-generate app_username if empty
		if app.AppUsername == "" {
			cleanName := strings.ToLower(strings.ReplaceAll(app.Name, " ", "_"))
			app.AppUsername = fmt.Sprintf("app_%s_%s", cleanName, generateSecureToken("", 3))
		}
		// Auto-generate app_password if empty
		if app.AppPassword == "" {
			app.AppPassword = generateSecureToken("ap_", 8)
		}
		// Auto-generate api_key if empty
		if app.APIKey == "" {
			app.APIKey = generateSecureToken("vdl_live_", 16)
		}
		app.IsActive = true

		if err := h.db.CreateAppCredential(&app); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(app)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) HandleAppByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/admin/apps/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, `{"error":"Invalid ID"}`, http.StatusBadRequest)
		return
	}

	existing, err := h.db.GetAppCredentialByID(id)
	if err != nil || existing == nil {
		http.Error(w, `{"error":"App credential not found"}`, http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(existing)

	case http.MethodPut:
		var updated model.AppCredential
		if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
			http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
			return
		}
		updated.ID = id
		if updated.AppPassword == "" {
			updated.AppPassword = existing.AppPassword
		}
		if updated.APIKey == "" {
			updated.APIKey = existing.APIKey
		}
		if updated.AppUsername == "" {
			updated.AppUsername = existing.AppUsername
		}
		if err := h.db.UpdateAppCredential(&updated); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updated)

	case http.MethodDelete:
		if err := h.db.DeleteAppCredential(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Deleted successfully"})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// Logs
func (h *AdminHandler) HandleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	limit := 50
	offset := 0
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 && l <= 500 {
		limit = l
	}
	if o, err := strconv.Atoi(q.Get("offset")); err == nil && o >= 0 {
		offset = o
	}
	status := q.Get("status")
	search := q.Get("search")

	logs, total, err := h.db.GetEmailLogs(limit, offset, status, search)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"total":  total,
		"limit":  limit,
		"offset": offset,
		"logs":   logs,
	})
}
