package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vdl/vdl_mail_gateway/internal/api"
	"github.com/vdl/vdl_mail_gateway/internal/config"
	"github.com/vdl/vdl_mail_gateway/internal/smtpin"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
	"github.com/vdl/vdl_mail_gateway/internal/web"
)

func main() {
	log.Println("==================================================")
	log.Println("           Starting VDL Email Gateway             ")
	log.Println("==================================================")

	// 1. Load Config
	cfg := config.Load()

	// 2. Initialize Database
	db, err := storage.InitDB(cfg.DBPath)
	if err != nil {
		log.Fatalf("[DB] Fatal: Failed to initialize SQLite database at %s: %v", cfg.DBPath, err)
	}
	defer db.Close()
	log.Printf("[DB] SQLite database initialized successfully at %s", cfg.DBPath)

	// 3. Start Inbound SMTP Servers (Port 2525 / STARTTLS and 465 / SSL)
	if err := smtpin.StartSMTPServers(db, cfg); err != nil {
		log.Fatalf("[SMTP] Failed to start SMTP servers: %v", err)
	}

	// 4. Setup HTTP Router & Web Dashboard
	router := api.SetupRouter(db, cfg, web.StaticFS)
	httpAddr := fmt.Sprintf("%s:%d", cfg.Host, cfg.HTTPPort)
	httpServer := &http.Server{
		Addr:         httpAddr,
		Handler:      router,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[HTTP] Web Dashboard & REST API listening on http://%s", httpAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[HTTP] HTTP server error: %v", err)
		}
	}()

	// 5. Graceful Shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("\n[GATEWAY] Shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("[HTTP] Server forced to shutdown: %v", err)
	}

	log.Println("[GATEWAY] Goodbye!")
}
