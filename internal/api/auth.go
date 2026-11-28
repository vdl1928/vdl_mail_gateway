package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/vdl/vdl_mail_gateway/internal/config"
	"github.com/vdl/vdl_mail_gateway/internal/model"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
)

type contextKey string

const (
	AppContextKey contextKey = "app_credential"
	UserContextKey contextKey = "admin_user"
)

// GenerateAdminToken creates a signed JWT for the admin session
func GenerateAdminToken(username string, cfg *config.Config) (string, error) {
	claims := jwt.MapClaims{
		"sub": username,
		"exp": time.Now().Add(24 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(cfg.JWTSecret))
}

// AdminAuthMiddleware validates JWT token for admin routes
func AdminAuthMiddleware(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				// Also check cookie for convenience in Web UI
				if cookie, err := r.Cookie("admin_token"); err == nil {
					authHeader = "Bearer " + cookie.Value
				}
			}

			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				http.Error(w, `{"error":"Unauthorized: Missing token"}`, http.StatusUnauthorized)
				return
			}

			tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
			token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
				if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, errors.New("unexpected signing method")
				}
				return []byte(cfg.JWTSecret), nil
			})

			if err != nil || !token.Valid {
				http.Error(w, `{"error":"Unauthorized: Invalid or expired token"}`, http.StatusUnauthorized)
				return
			}

			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				http.Error(w, `{"error":"Unauthorized: Invalid token claims"}`, http.StatusUnauthorized)
				return
			}

			username, _ := claims["sub"].(string)
			ctx := context.WithValue(r.Context(), UserContextKey, username)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// APIKeyAuthMiddleware validates API Key for outbound sending route (/api/v1/send)
func APIKeyAuthMiddleware(db *storage.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiKey := ""
			authHeader := r.Header.Get("Authorization")
			if strings.HasPrefix(authHeader, "Bearer ") {
				apiKey = strings.TrimPrefix(authHeader, "Bearer ")
			} else if key := r.Header.Get("X-API-Key"); key != "" {
				apiKey = key
			}

			if apiKey == "" {
				http.Error(w, `{"error":"Unauthorized: Missing API Key"}`, http.StatusUnauthorized)
				return
			}

			cred, err := db.GetAppCredentialByAPIKey(apiKey)
			if err != nil || cred == nil {
				http.Error(w, `{"error":"Unauthorized: Invalid API Key"}`, http.StatusUnauthorized)
				return
			}

			if !cred.IsActive {
				http.Error(w, `{"error":"Forbidden: App credential is deactivated"}`, http.StatusForbidden)
				return
			}

			ctx := context.WithValue(r.Context(), AppContextKey, cred)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
