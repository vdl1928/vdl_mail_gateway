package api

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"github.com/vdl/vdl_mail_gateway/internal/config"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
)

// SetupRouter creates the main HTTP handler
func SetupRouter(db *storage.DB, cfg *config.Config, staticFS embed.FS) http.Handler {
	mux := http.NewServeMux()

	sendHandler := NewSendHandler(db)
	adminHandler := NewAdminHandler(db, cfg)

	// Inbound Email REST API (Protected by API Key)
	apiAuth := APIKeyAuthMiddleware(db)
	mux.Handle("/api/v1/send", apiAuth(http.HandlerFunc(sendHandler.HandleSend)))

	// Admin Authentication
	mux.HandleFunc("/api/admin/login", adminHandler.HandleLogin)

	// Admin API (Protected by JWT)
	adminAuth := AdminAuthMiddleware(cfg)
	mux.Handle("/api/admin/stats", adminAuth(http.HandlerFunc(adminHandler.HandleStats)))
	mux.Handle("/api/admin/upstreams", adminAuth(http.HandlerFunc(adminHandler.HandleUpstreams)))
	mux.Handle("/api/admin/upstreams/", adminAuth(http.HandlerFunc(adminHandler.HandleUpstreamByID)))
	mux.Handle("/api/admin/apps", adminAuth(http.HandlerFunc(adminHandler.HandleApps)))
	mux.Handle("/api/admin/apps/", adminAuth(http.HandlerFunc(adminHandler.HandleAppByID)))
	mux.Handle("/api/admin/logs", adminAuth(http.HandlerFunc(adminHandler.HandleLogs)))

	// Health check
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	// Static Web Dashboard files
	subFS, err := fs.Sub(staticFS, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(subFS))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(w, r)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}

	// Global CORS and Header middleware
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		mux.ServeHTTP(w, r)
	})
}
