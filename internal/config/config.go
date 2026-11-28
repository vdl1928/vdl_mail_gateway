package config

import (
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type Config struct {
	Host                  string
	HTTPPort              int
	SMTPPort              int
	SMTPAltPort           int
	SMTPTLSPort           int
	SMTPDomain            string
	TLSCertFile           string
	TLSKeyFile            string
	SMTPAllowInsecureAuth bool
	DBPath                string
	AdminUser             string
	AdminPassword         string
	JWTSecret             string
	RateLimitPerMin       int
}

func Load() *Config {
	_ = godotenv.Load()

	cfg := &Config{
		Host:                  getEnv("HOST", "0.0.0.0"),
		HTTPPort:              getEnvAsInt("HTTP_PORT", 8080),
		SMTPPort:              getEnvAsInt("SMTP_PORT", 587),
		SMTPAltPort:           getEnvAsInt("SMTP_ALT_PORT", 2525),
		SMTPTLSPort:           getEnvAsInt("SMTP_TLS_PORT", 465),
		SMTPDomain:            getEnv("SMTP_DOMAIN", "localhost"),
		TLSCertFile:           getEnv("TLS_CERT_FILE", "certs/fullchain.pem"),
		TLSKeyFile:            getEnv("TLS_KEY_FILE", "certs/privkey.pem"),
		SMTPAllowInsecureAuth: getEnvAsBool("SMTP_ALLOW_INSECURE_AUTH", true),
		DBPath:                getEnv("DB_PATH", "data/gateway.db"),
		AdminUser:             getEnv("ADMIN_USER", "admin"),
		AdminPassword:         getEnv("ADMIN_PASSWORD", "admin123456"),
		JWTSecret:             getEnv("JWT_SECRET", "default_insecure_jwt_secret_change_me"),
		RateLimitPerMin:       getEnvAsInt("GLOBAL_RATE_LIMIT_PER_MINUTE", 120),
	}

	return cfg
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func getEnvAsInt(key string, defaultVal int) int {
	valStr := os.Getenv(key)
	if val, err := strconv.Atoi(valStr); err == nil {
		return val
	}
	return defaultVal
}

func getEnvAsBool(key string, defaultVal bool) bool {
	valStr := os.Getenv(key)
	if val, err := strconv.ParseBool(valStr); err == nil {
		return val
	}
	return defaultVal
}
