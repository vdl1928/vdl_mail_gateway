package storage

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vdl/vdl_mail_gateway/internal/crypto"
	"github.com/vdl/vdl_mail_gateway/internal/model"
	_ "modernc.org/sqlite"
)

type DB struct {
	db *sql.DB
}

func InitDB(dbPath string) (*DB, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create db directory: %w", err)
	}

	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	db.SetMaxOpenConns(1) // SQLite performs best with 1 writer connection

	schema := `
	CREATE TABLE IF NOT EXISTS upstream_accounts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		host TEXT NOT NULL,
		port INTEGER NOT NULL,
		username TEXT NOT NULL,
		password TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL DEFAULT '',
		is_zero_knowledge INTEGER NOT NULL DEFAULT 1,
		encryption TEXT NOT NULL DEFAULT 'TLS',
		default_from TEXT NOT NULL DEFAULT '',
		is_active INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS app_credentials (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		upstream_account_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		app_username TEXT NOT NULL UNIQUE,
		app_password TEXT NOT NULL DEFAULT '',
		app_password_hash TEXT NOT NULL DEFAULT '',
		api_key TEXT NOT NULL UNIQUE,
		api_key_hash TEXT NOT NULL DEFAULT '',
		encrypted_smtp_password_app TEXT NOT NULL DEFAULT '',
		encrypted_smtp_password_api TEXT NOT NULL DEFAULT '',
		from_name TEXT NOT NULL DEFAULT '',
		signature TEXT NOT NULL DEFAULT '',
		allowed_from TEXT NOT NULL DEFAULT '',
		is_active INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_used_at DATETIME,
		FOREIGN KEY(upstream_account_id) REFERENCES upstream_accounts(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS email_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		upstream_account_id INTEGER NOT NULL,
		upstream_account_name TEXT NOT NULL DEFAULT '',
		app_credential_id INTEGER NOT NULL,
		app_credential_name TEXT NOT NULL DEFAULT '',
		protocol TEXT NOT NULL,
		client_ip TEXT NOT NULL DEFAULT '',
		from_address TEXT NOT NULL DEFAULT '',
		to_addresses TEXT NOT NULL DEFAULT '',
		subject TEXT NOT NULL DEFAULT '',
		body_text TEXT NOT NULL DEFAULT '',
		body_html TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL,
		error_message TEXT NOT NULL DEFAULT '',
		upstream_response TEXT NOT NULL DEFAULT '',
		message_id TEXT NOT NULL DEFAULT '',
		size_bytes INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_logs_created_at ON email_logs(created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_logs_app_id ON email_logs(app_credential_id);
	CREATE INDEX IF NOT EXISTS idx_logs_upstream_id ON email_logs(upstream_account_id);
	`

	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	// Safe alter table migrations if updating an existing database
	safeAlter(db, "ALTER TABLE upstream_accounts ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE upstream_accounts ADD COLUMN is_zero_knowledge INTEGER NOT NULL DEFAULT 1")
	safeAlter(db, "ALTER TABLE upstream_accounts ADD COLUMN encrypted_password TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE upstream_accounts ADD COLUMN encrypted_udk_by_master TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN app_password_hash TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN api_key_hash TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN encrypted_smtp_password_app TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN encrypted_smtp_password_api TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN from_name TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE app_credentials ADD COLUMN signature TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE email_logs ADD COLUMN body_text TEXT NOT NULL DEFAULT ''")
	safeAlter(db, "ALTER TABLE email_logs ADD COLUMN body_html TEXT NOT NULL DEFAULT ''")
	// Cleanse any existing plain passwords from database in Zero-Knowledge mode
	safeAlter(db, "UPDATE app_credentials SET app_password = '', api_key = 'zk_' || app_username WHERE encrypted_smtp_password_app != '' AND api_key NOT LIKE 'zk_%'")

	return &DB{db: db}, nil
}

func safeAlter(db *sql.DB, sqlQuery string) {
	_, _ = db.Exec(sqlQuery)
}

func (s *DB) Close() error {
	return s.db.Close()
}

// ---------------- Upstream Accounts ----------------

func (s *DB) GetUpstreamAccounts() ([]*model.UpstreamAccount, error) {
	rows, err := s.db.Query(`
		SELECT id, name, host, port, username, password, password_hash, encrypted_password, encrypted_udk_by_master, is_zero_knowledge, encryption, default_from, is_active, created_at, updated_at
		FROM upstream_accounts ORDER BY id DESC`)
	if err != nil {
		return make([]*model.UpstreamAccount, 0), err
	}
	defer rows.Close()

	list := make([]*model.UpstreamAccount, 0)
	for rows.Next() {
		var a model.UpstreamAccount
		var isActiveInt, isZKInt int
		if err := rows.Scan(&a.ID, &a.Name, &a.Host, &a.Port, &a.Username, &a.Password, &a.PasswordHash, &a.EncryptedPassword, &a.EncryptedUDKByMaster, &isZKInt, &a.Encryption, &a.DefaultFrom, &isActiveInt, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return make([]*model.UpstreamAccount, 0), err
		}
		a.IsActive = (isActiveInt == 1)
		a.IsZeroKnowledge = (isZKInt == 1)
		list = append(list, &a)
	}
	return list, nil
}

func (s *DB) GetUpstreamAccountByID(id int64) (*model.UpstreamAccount, error) {
	var a model.UpstreamAccount
	var isActiveInt, isZKInt int
	err := s.db.QueryRow(`
		SELECT id, name, host, port, username, password, password_hash, encrypted_password, encrypted_udk_by_master, is_zero_knowledge, encryption, default_from, is_active, created_at, updated_at
		FROM upstream_accounts WHERE id = ?`, id).
		Scan(&a.ID, &a.Name, &a.Host, &a.Port, &a.Username, &a.Password, &a.PasswordHash, &a.EncryptedPassword, &a.EncryptedUDKByMaster, &isZKInt, &a.Encryption, &a.DefaultFrom, &isActiveInt, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	a.IsActive = (isActiveInt == 1)
	a.IsZeroKnowledge = (isZKInt == 1)
	return &a, nil
}

func (s *DB) CreateUpstreamAccount(a *model.UpstreamAccount) error {
	now := time.Now()
	isActiveInt := 0
	if a.IsActive {
		isActiveInt = 1
	}
	isZKInt := 0
	if a.IsZeroKnowledge {
		isZKInt = 1
	}
	res, err := s.db.Exec(`
		INSERT INTO upstream_accounts (name, host, port, username, password, password_hash, encrypted_password, encrypted_udk_by_master, is_zero_knowledge, encryption, default_from, is_active, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Name, a.Host, a.Port, a.Username, a.Password, a.PasswordHash, a.EncryptedPassword, a.EncryptedUDKByMaster, isZKInt, a.Encryption, a.DefaultFrom, isActiveInt, now, now)
	if err != nil {
		return err
	}
	a.ID, err = res.LastInsertId()
	a.CreatedAt = now
	a.UpdatedAt = now
	return err
}

func (s *DB) UpdateUpstreamAccount(a *model.UpstreamAccount) error {
	now := time.Now()
	isActiveInt := 0
	if a.IsActive {
		isActiveInt = 1
	}
	isZKInt := 0
	if a.IsZeroKnowledge {
		isZKInt = 1
	}
	_, err := s.db.Exec(`
		UPDATE upstream_accounts
		SET name = ?, host = ?, port = ?, username = ?, password = ?, password_hash = ?, encrypted_password = ?, encrypted_udk_by_master = ?, is_zero_knowledge = ?, encryption = ?, default_from = ?, is_active = ?, updated_at = ?
		WHERE id = ?`,
		a.Name, a.Host, a.Port, a.Username, a.Password, a.PasswordHash, a.EncryptedPassword, a.EncryptedUDKByMaster, isZKInt, a.Encryption, a.DefaultFrom, isActiveInt, now, a.ID)
	return err
}

func (s *DB) DeleteUpstreamAccount(id int64) error {
	_, err := s.db.Exec("DELETE FROM upstream_accounts WHERE id = ?", id)
	return err
}

// ---------------- App Credentials ----------------

func (s *DB) GetAppCredentials() ([]*model.AppCredential, error) {
	rows, err := s.db.Query(`
		SELECT c.id, c.upstream_account_id, COALESCE(u.name, '') as upstream_name, c.name, c.app_username, c.app_password, c.app_password_hash, c.api_key, c.api_key_hash, c.encrypted_smtp_password_app, c.encrypted_smtp_password_api, c.from_name, c.signature, c.allowed_from, c.is_active, c.created_at, c.last_used_at
		FROM app_credentials c
		LEFT JOIN upstream_accounts u ON c.upstream_account_id = u.id
		ORDER BY c.id DESC`)
	if err != nil {
		return make([]*model.AppCredential, 0), err
	}
	defer rows.Close()

	list := make([]*model.AppCredential, 0)
	for rows.Next() {
		var c model.AppCredential
		var isActiveInt int
		var lastUsed sql.NullTime
		if err := rows.Scan(&c.ID, &c.UpstreamAccountID, &c.UpstreamAccountName, &c.Name, &c.AppUsername, &c.AppPassword, &c.AppPasswordHash, &c.APIKey, &c.APIKeyHash, &c.EncryptedSMTPPasswordApp, &c.EncryptedSMTPPasswordAPI, &c.FromName, &c.Signature, &c.AllowedFrom, &isActiveInt, &c.CreatedAt, &lastUsed); err != nil {
			return make([]*model.AppCredential, 0), err
		}
		c.IsActive = (isActiveInt == 1)
		if lastUsed.Valid {
			c.LastUsedAt = &lastUsed.Time
		}
		list = append(list, &c)
	}
	return list, nil
}

func (s *DB) GetAppCredentialByID(id int64) (*model.AppCredential, error) {
	var c model.AppCredential
	var isActiveInt int
	var lastUsed sql.NullTime
	err := s.db.QueryRow(`
		SELECT c.id, c.upstream_account_id, COALESCE(u.name, '') as upstream_name, c.name, c.app_username, c.app_password, c.app_password_hash, c.api_key, c.api_key_hash, c.encrypted_smtp_password_app, c.encrypted_smtp_password_api, c.from_name, c.signature, c.allowed_from, c.is_active, c.created_at, c.last_used_at
		FROM app_credentials c
		LEFT JOIN upstream_accounts u ON c.upstream_account_id = u.id
		WHERE c.id = ?`, id).
		Scan(&c.ID, &c.UpstreamAccountID, &c.UpstreamAccountName, &c.Name, &c.AppUsername, &c.AppPassword, &c.AppPasswordHash, &c.APIKey, &c.APIKeyHash, &c.EncryptedSMTPPasswordApp, &c.EncryptedSMTPPasswordAPI, &c.FromName, &c.Signature, &c.AllowedFrom, &isActiveInt, &c.CreatedAt, &lastUsed)
	if err != nil {
		return nil, err
	}
	c.IsActive = (isActiveInt == 1)
	if lastUsed.Valid {
		c.LastUsedAt = &lastUsed.Time
	}
	return &c, nil
}

func (s *DB) GetAppCredentialByUsername(username string) (*model.AppCredential, error) {
	var c model.AppCredential
	var isActiveInt int
	var lastUsed sql.NullTime
	err := s.db.QueryRow(`
		SELECT c.id, c.upstream_account_id, COALESCE(u.name, '') as upstream_name, c.name, c.app_username, c.app_password, c.app_password_hash, c.api_key, c.api_key_hash, c.encrypted_smtp_password_app, c.encrypted_smtp_password_api, c.from_name, c.signature, c.allowed_from, c.is_active, c.created_at, c.last_used_at
		FROM app_credentials c
		LEFT JOIN upstream_accounts u ON c.upstream_account_id = u.id
		WHERE c.app_username = ?`, username).
		Scan(&c.ID, &c.UpstreamAccountID, &c.UpstreamAccountName, &c.Name, &c.AppUsername, &c.AppPassword, &c.AppPasswordHash, &c.APIKey, &c.APIKeyHash, &c.EncryptedSMTPPasswordApp, &c.EncryptedSMTPPasswordAPI, &c.FromName, &c.Signature, &c.AllowedFrom, &isActiveInt, &c.CreatedAt, &lastUsed)
	if err != nil {
		return nil, err
	}
	c.IsActive = (isActiveInt == 1)
	if lastUsed.Valid {
		c.LastUsedAt = &lastUsed.Time
	}
	return &c, nil
}

func (s *DB) GetAppCredentialByAPIKey(apiKey string) (*model.AppCredential, error) {
	keyHash := crypto.HashPassword(apiKey)
	var c model.AppCredential
	var isActiveInt int
	var lastUsed sql.NullTime
	err := s.db.QueryRow(`
		SELECT c.id, c.upstream_account_id, COALESCE(u.name, '') as upstream_name, c.name, c.app_username, c.app_password, c.app_password_hash, c.api_key, c.api_key_hash, c.encrypted_smtp_password_app, c.encrypted_smtp_password_api, c.from_name, c.signature, c.allowed_from, c.is_active, c.created_at, c.last_used_at
		FROM app_credentials c
		LEFT JOIN upstream_accounts u ON c.upstream_account_id = u.id
		WHERE c.api_key_hash = ? OR c.api_key = ?`, keyHash, apiKey).
		Scan(&c.ID, &c.UpstreamAccountID, &c.UpstreamAccountName, &c.Name, &c.AppUsername, &c.AppPassword, &c.AppPasswordHash, &c.APIKey, &c.APIKeyHash, &c.EncryptedSMTPPasswordApp, &c.EncryptedSMTPPasswordAPI, &c.FromName, &c.Signature, &c.AllowedFrom, &isActiveInt, &c.CreatedAt, &lastUsed)
	if err != nil {
		return nil, err
	}
	c.IsActive = (isActiveInt == 1)
	if lastUsed.Valid {
		c.LastUsedAt = &lastUsed.Time
	}
	return &c, nil
}

func (s *DB) CreateAppCredential(c *model.AppCredential) error {
	now := time.Now()
	isActiveInt := 0
	if c.IsActive {
		isActiveInt = 1
	}

	// In Zero-Knowledge architecture, never save plaintext passwords or keys to database
	storedPassword := ""
	storedAPIKey := ""
	if c.EncryptedSMTPPasswordApp == "" {
		storedPassword = c.AppPassword
		storedAPIKey = c.APIKey
	} else {
		// Zero-Knowledge mode: store non-revealing unique token to avoid UNIQUE constraint violation on legacy schemas
		storedAPIKey = fmt.Sprintf("zk_%s", c.AppUsername)
	}

	res, err := s.db.Exec(`
		INSERT INTO app_credentials (upstream_account_id, name, app_username, app_password, app_password_hash, api_key, api_key_hash, encrypted_smtp_password_app, encrypted_smtp_password_api, from_name, signature, allowed_from, is_active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.UpstreamAccountID, c.Name, c.AppUsername, storedPassword, c.AppPasswordHash, storedAPIKey, c.APIKeyHash, c.EncryptedSMTPPasswordApp, c.EncryptedSMTPPasswordAPI, c.FromName, c.Signature, c.AllowedFrom, isActiveInt, now)
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	c.CreatedAt = now
	return err
}

func (s *DB) UpdateAppCredential(c *model.AppCredential) error {
	isActiveInt := 0
	if c.IsActive {
		isActiveInt = 1
	}
	_, err := s.db.Exec(`
		UPDATE app_credentials
		SET upstream_account_id = ?, name = ?, from_name = ?, signature = ?, allowed_from = ?, is_active = ?
		WHERE id = ?`,
		c.UpstreamAccountID, c.Name, c.FromName, c.Signature, c.AllowedFrom, isActiveInt, c.ID)
	return err
}

func (s *DB) DeleteAppCredential(id int64) error {
	_, err := s.db.Exec("DELETE FROM app_credentials WHERE id = ?", id)
	return err
}

func (s *DB) UpdateAppLastUsed(id int64) error {
	_, err := s.db.Exec("UPDATE app_credentials SET last_used_at = ? WHERE id = ?", time.Now(), id)
	return err
}

// ---------------- Email Logs ----------------

func (s *DB) CreateEmailLog(l *model.EmailLog) error {
	now := time.Now()
	res, err := s.db.Exec(`
		INSERT INTO email_logs (upstream_account_id, upstream_account_name, app_credential_id, app_credential_name, protocol, client_ip, from_address, to_addresses, subject, body_text, body_html, status, error_message, upstream_response, message_id, size_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.UpstreamAccountID, l.UpstreamAccountName, l.AppCredentialID, l.AppCredentialName, l.Protocol, l.ClientIP, l.FromAddress, l.ToAddresses, l.Subject, l.BodyText, l.BodyHTML, l.Status, l.ErrorMessage, l.UpstreamResponse, l.MessageID, l.SizeBytes, now)
	if err != nil {
		return err
	}
	l.ID, err = res.LastInsertId()
	l.CreatedAt = now
	return err
}

func (s *DB) GetEmailLogs(limit, offset int, status, search string) ([]*model.EmailLog, int64, error) {
	where := "WHERE 1=1"
	var args []interface{}

	if status != "" && status != "ALL" {
		where += " AND status = ?"
		args = append(args, status)
	}
	if search != "" {
		where += " AND (subject LIKE ? OR from_address LIKE ? OR to_addresses LIKE ? OR app_credential_name LIKE ?)"
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern, pattern, pattern)
	}

	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM email_logs %s", where)
	var total int64
	if err := s.db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return make([]*model.EmailLog, 0), 0, err
	}

	query := fmt.Sprintf(`
		SELECT id, upstream_account_id, upstream_account_name, app_credential_id, app_credential_name, protocol, client_ip, from_address, to_addresses, subject, body_text, body_html, status, error_message, upstream_response, message_id, size_bytes, created_at
		FROM email_logs
		%s
		ORDER BY id DESC
		LIMIT ? OFFSET ?`, where)

	queryArgs := append(args, limit, offset)
	rows, err := s.db.Query(query, queryArgs...)
	if err != nil {
		return make([]*model.EmailLog, 0), 0, err
	}
	defer rows.Close()

	logs := make([]*model.EmailLog, 0)
	for rows.Next() {
		var l model.EmailLog
		if err := rows.Scan(&l.ID, &l.UpstreamAccountID, &l.UpstreamAccountName, &l.AppCredentialID, &l.AppCredentialName, &l.Protocol, &l.ClientIP, &l.FromAddress, &l.ToAddresses, &l.Subject, &l.BodyText, &l.BodyHTML, &l.Status, &l.ErrorMessage, &l.UpstreamResponse, &l.MessageID, &l.SizeBytes, &l.CreatedAt); err != nil {
			return make([]*model.EmailLog, 0), 0, err
		}
		logs = append(logs, &l)
	}

	return logs, total, nil
}

// ---------------- Stats ----------------

func (s *DB) GetStats() (*model.StatsSummary, error) {
	var stats model.StatsSummary
	_ = s.db.QueryRow("SELECT COUNT(*) FROM email_logs").Scan(&stats.TotalEmails)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM email_logs WHERE status = 'SUCCESS'").Scan(&stats.SuccessEmails)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM email_logs WHERE status = 'FAILED'").Scan(&stats.FailedEmails)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM app_credentials WHERE is_active = 1").Scan(&stats.ActiveApps)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM upstream_accounts WHERE is_active = 1").Scan(&stats.ActiveUpstreams)
	return &stats, nil
}
