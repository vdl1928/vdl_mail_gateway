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
	"github.com/vdl/vdl_mail_gateway/internal/crypto"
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

		// Zero-Knowledge processing:
		// Always hash the master password. If Zero-Knowledge is enabled, clear the plaintext password and establish Envelope Encryption (UDK).
		if acc.Password != "" {
			acc.PasswordHash = crypto.HashPassword(acc.Password)
			if acc.IsZeroKnowledge {
				udk := crypto.GenerateRandomKey()
				encPass, err := crypto.EncryptAESGCM(acc.Password, udk)
				if err != nil {
					http.Error(w, `{"error":"Failed to encrypt master password with UDK"}`, http.StatusInternalServerError)
					return
				}
				encUDK, err := crypto.EncryptAESGCM(udk, acc.Password)
				if err != nil {
					http.Error(w, `{"error":"Failed to encrypt UDK with master password"}`, http.StatusInternalServerError)
					return
				}
				acc.EncryptedPassword = encPass
				acc.EncryptedUDKByMaster = encUDK
				acc.Password = "" // NEVER store plaintext!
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
		var req struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		testAccount := *existing
		if req.Password != "" {
			// Verify hash if account is Zero-Knowledge
			if existing.IsZeroKnowledge && existing.PasswordHash != "" {
				if crypto.HashPassword(req.Password) != existing.PasswordHash {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"success": false,
						"error":   "The provided master SMTP password does not match the stored verification hash.",
					})
					return
				}
			}
			testAccount.Password = req.Password
		} else if existing.IsZeroKnowledge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "Zero-Knowledge mode is active. Please provide the SMTP password to test the connection.",
			})
			return
		}

		if err := smtpout.TestConnection(&testAccount); err != nil {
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
		var req struct {
			Name                string `json:"name"`
			Host                string `json:"host"`
			Port                int    `json:"port"`
			Username            string `json:"username"`
			Password            string `json:"password"`
			DefaultFrom         string `json:"default_from"`
			IsZeroKnowledge     bool   `json:"is_zero_knowledge"`
			Encryption          string `json:"encryption"`
			IsActive            bool   `json:"is_active"`
			OldPassword         string `json:"old_password"`
			ExistingAppPassword string `json:"existing_app_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"Invalid JSON: `+err.Error()+`"}`, http.StatusBadRequest)
			return
		}

		updated := *existing
		if req.Name != "" {
			updated.Name = req.Name
		}
		if req.Host != "" {
			updated.Host = req.Host
		}
		if req.Port != 0 {
			updated.Port = req.Port
		}
		if req.Username != "" {
			updated.Username = req.Username
		}
		updated.DefaultFrom = req.DefaultFrom
		updated.Encryption = req.Encryption
		updated.IsZeroKnowledge = req.IsZeroKnowledge
		updated.IsActive = req.IsActive

		// Check if password is being updated
		if req.Password != "" && req.Password != "********" {
			if updated.IsZeroKnowledge {
				// We need the UDK to re-encrypt the new password without breaking existing App Credentials
				var udk string
				if req.OldPassword != "" {
					if crypto.HashPassword(req.OldPassword) != existing.PasswordHash {
						http.Error(w, `{"error":"Provided Current (Old) Master Password does not match verification hash"}`, http.StatusBadRequest)
						return
					}
					if existing.EncryptedUDKByMaster != "" {
						dec, err := crypto.DecryptAESGCM(existing.EncryptedUDKByMaster, req.OldPassword)
						if err == nil {
							udk = dec
						}
					}
					if udk == "" {
						// Upgrade legacy account: generate fresh UDK
						udk = crypto.GenerateRandomKey()
					}
				} else if req.ExistingAppPassword != "" {
					existingApps, _ := h.db.GetAppCredentials()
					for _, ea := range existingApps {
						if ea.UpstreamAccountID == existing.ID && ea.EncryptedSMTPPasswordApp != "" {
							if existing.EncryptedPassword != "" {
								decUDK, err := crypto.DecryptAESGCM(ea.EncryptedSMTPPasswordApp, req.ExistingAppPassword)
								if err == nil {
									testPass, err2 := crypto.DecryptAESGCM(existing.EncryptedPassword, decUDK)
									if err2 == nil && crypto.HashPassword(testPass) == existing.PasswordHash {
										udk = decUDK
										break
									}
								}
							} else {
								// Legacy
								decPass, err := crypto.DecryptAESGCM(ea.EncryptedSMTPPasswordApp, req.ExistingAppPassword)
								if err == nil && crypto.HashPassword(decPass) == existing.PasswordHash {
									udk = crypto.GenerateRandomKey()
									break
								}
							}
						}
					}
					if udk == "" {
						http.Error(w, `{"error":"Could not decrypt UDK with the provided App Password"}`, http.StatusBadRequest)
						return
					}
				} else {
					http.Error(w, `{"error":"Changing master password in Zero-Knowledge mode requires your Current (Old) Master Password or an Existing App Password"}`, http.StatusBadRequest)
					return
				}

				// Encrypt NEW password with UDK
				encPass, err := crypto.EncryptAESGCM(req.Password, udk)
				if err != nil {
					http.Error(w, `{"error":"Failed to encrypt password with UDK"}`, http.StatusInternalServerError)
					return
				}
				// Encrypt UDK with NEW password
				encUDK, err := crypto.EncryptAESGCM(udk, req.Password)
				if err != nil {
					http.Error(w, `{"error":"Failed to encrypt UDK with master password"}`, http.StatusInternalServerError)
					return
				}
				updated.EncryptedPassword = encPass
				updated.EncryptedUDKByMaster = encUDK
				updated.PasswordHash = crypto.HashPassword(req.Password)
				updated.Password = ""
				crypto.GetCache().InvalidateAll()
			} else {
				updated.Password = req.Password
				updated.PasswordHash = crypto.HashPassword(req.Password)
				updated.EncryptedPassword = ""
				updated.EncryptedUDKByMaster = ""
			}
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
		// In Zero-Knowledge architecture, never return passwords or API keys in list view
		for _, item := range list {
			item.AppPassword = "•••••••• (Zero-Knowledge Protected)"
			item.APIKey = "•••••••• (Zero-Knowledge Protected)"
		}
		_ = json.NewEncoder(w).Encode(list)

	case http.MethodPost:
		var req model.CreateAppCredentialRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"Invalid JSON: `+err.Error()+`"}`, http.StatusBadRequest)
			return
		}
		if req.Name == "" || req.UpstreamAccountID == 0 {
			http.Error(w, `{"error":"Missing required fields: name, upstream_account_id"}`, http.StatusBadRequest)
			return
		}

		upstream, err := h.db.GetUpstreamAccountByID(req.UpstreamAccountID)
		if err != nil || upstream == nil {
			http.Error(w, `{"error":"Selected Upstream account not found"}`, http.StatusBadRequest)
			return
		}

		// Resolve UDK for Envelope Encryption (or master password for standard storage)
		var udk string
		if upstream.IsZeroKnowledge {
			if req.MasterSMTPPassword != "" {
				// Field A: verify hash
				if crypto.HashPassword(req.MasterSMTPPassword) != upstream.PasswordHash {
					http.Error(w, `{"error":"Provided Master SMTP Password does not match the verification hash"}`, http.StatusBadRequest)
					return
				}
				if upstream.EncryptedUDKByMaster != "" {
					dec, err := crypto.DecryptAESGCM(upstream.EncryptedUDKByMaster, req.MasterSMTPPassword)
					if err == nil {
						udk = dec
					}
				}
				if udk == "" {
					// Upgrade legacy account on the fly: generate UDK and upgrade upstream
					udk = crypto.GenerateRandomKey()
					encPass, _ := crypto.EncryptAESGCM(req.MasterSMTPPassword, udk)
					encUDK, _ := crypto.EncryptAESGCM(udk, req.MasterSMTPPassword)
					upstream.EncryptedPassword = encPass
					upstream.EncryptedUDKByMaster = encUDK
					_ = h.db.UpdateUpstreamAccount(upstream)
				}
			} else if req.ExistingAppPassword != "" {
				// Field B: decrypt using existing app password
				existingApps, _ := h.db.GetAppCredentials()
				for _, ea := range existingApps {
					if ea.UpstreamAccountID == upstream.ID && ea.EncryptedSMTPPasswordApp != "" {
						if upstream.EncryptedPassword != "" {
							decUDK, err := crypto.DecryptAESGCM(ea.EncryptedSMTPPasswordApp, req.ExistingAppPassword)
							if err == nil {
								testPass, err2 := crypto.DecryptAESGCM(upstream.EncryptedPassword, decUDK)
								if err2 == nil && crypto.HashPassword(testPass) == upstream.PasswordHash {
									udk = decUDK
									break
								}
							}
						} else {
							// Legacy fallback
							decPass, err := crypto.DecryptAESGCM(ea.EncryptedSMTPPasswordApp, req.ExistingAppPassword)
							if err == nil && crypto.HashPassword(decPass) == upstream.PasswordHash {
								udk = crypto.GenerateRandomKey()
								encPass, _ := crypto.EncryptAESGCM(decPass, udk)
								encUDK, _ := crypto.EncryptAESGCM(udk, decPass)
								upstream.EncryptedPassword = encPass
								upstream.EncryptedUDKByMaster = encUDK
								_ = h.db.UpdateUpstreamAccount(upstream)
								break
							}
						}
					}
				}
				if udk == "" {
					http.Error(w, `{"error":"Could not decrypt Upstream Data Key using the provided existing App Password"}`, http.StatusBadRequest)
					return
				}
			} else {
				http.Error(w, `{"error":"Zero-Knowledge account requires Master SMTP Password or an Existing App Password to encrypt new credentials"}`, http.StatusBadRequest)
				return
			}
		} else {
			udk = upstream.Password
		}

		// Auto-generate app_username if empty
		appUsername := req.AppUsername
		if appUsername == "" {
			cleanName := strings.ToLower(strings.ReplaceAll(req.Name, " ", "_"))
			cleanName = strings.ReplaceAll(cleanName, "-", "_")
			appUsername = fmt.Sprintf("app_%s_%s", cleanName, generateSecureToken("", 3))
		}

		// Generate random App Password and API Key
		rawAppPassword := generateSecureToken("ap_", 8)
		rawAPIKey := generateSecureToken("vdl_live_", 16)

		// Encrypt UDK with newly generated App Password and API Key
		encApp, err := crypto.EncryptAESGCM(udk, rawAppPassword)
		if err != nil {
			http.Error(w, `{"error":"Failed to encrypt password: `+err.Error()+`"}`, http.StatusInternalServerError)
			return
		}

		encAPI, err := crypto.EncryptAESGCM(udk, rawAPIKey)
		if err != nil {
			http.Error(w, `{"error":"Failed to encrypt password: `+err.Error()+`"}`, http.StatusInternalServerError)
			return
		}

		appRecord := model.AppCredential{
			UpstreamAccountID:        upstream.ID,
			UpstreamAccountName:      upstream.Name,
			Name:                     req.Name,
			AppUsername:              appUsername,
			AppPassword:              rawAppPassword, // Will be returned to user this turn only
			AppPasswordHash:          crypto.HashPassword(rawAppPassword),
			APIKey:                   rawAPIKey,      // Will be returned to user this turn only
			APIKeyHash:               crypto.HashPassword(rawAPIKey),
			EncryptedSMTPPasswordApp: encApp,
			EncryptedSMTPPasswordAPI: encAPI,
			FromName:                 req.FromName,
			Signature:                req.Signature,
			AllowedFrom:              req.AllowedFrom,
			IsActive:                 true,
		}

		if err := h.db.CreateAppCredential(&appRecord); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		// Return newly created credentials so user can copy them once
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(appRecord)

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
		existing.AppPassword = "••••••••"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(existing)

	case http.MethodPut:
		var req struct {
			Name              *string `json:"name"`
			FromName          *string `json:"from_name"`
			Signature         *string `json:"signature"`
			AllowedFrom       *string `json:"allowed_from"`
			IsActive          *bool   `json:"is_active"`
			UpstreamAccountID *int64  `json:"upstream_account_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"Invalid JSON: `+err.Error()+`"}`, http.StatusBadRequest)
			return
		}
		updated := *existing
		if req.Name != nil && *req.Name != "" {
			updated.Name = *req.Name
		}
		if req.FromName != nil {
			updated.FromName = *req.FromName
		}
		if req.Signature != nil {
			updated.Signature = *req.Signature
		}
		if req.AllowedFrom != nil {
			updated.AllowedFrom = *req.AllowedFrom
		}
		if req.IsActive != nil {
			updated.IsActive = *req.IsActive
		}
		if req.UpstreamAccountID != nil && *req.UpstreamAccountID != 0 {
			updated.UpstreamAccountID = *req.UpstreamAccountID
		}
		if err := h.db.UpdateAppCredential(&updated); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		crypto.GetCache().Invalidate(id)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "Updated successfully",
			"app":     updated,
		})

	case http.MethodDelete:
		if err := h.db.DeleteAppCredential(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		crypto.GetCache().Invalidate(id)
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
