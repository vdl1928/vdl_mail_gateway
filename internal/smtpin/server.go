package smtpin

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/vdl/vdl_mail_gateway/internal/config"
	"github.com/vdl/vdl_mail_gateway/internal/crypto"
	"github.com/vdl/vdl_mail_gateway/internal/model"
	"github.com/vdl/vdl_mail_gateway/internal/smtpout"
	"github.com/vdl/vdl_mail_gateway/internal/storage"
)

type Backend struct {
	db  *storage.DB
	cfg *config.Config
}

func NewBackend(db *storage.DB, cfg *config.Config) *Backend {
	return &Backend{db: db, cfg: cfg}
}

func (b *Backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	clientIP := ""
	if addr := c.Conn().RemoteAddr(); addr != nil {
		if tcpAddr, ok := addr.(*net.TCPAddr); ok {
			clientIP = tcpAddr.IP.String()
		} else {
			clientIP = addr.String()
		}
	}
	return &Session{
		backend:  b,
		clientIP: clientIP,
	}, nil
}

type Session struct {
	backend       *Backend
	clientIP      string
	appCredential *model.AppCredential
	upstream      *model.UpstreamAccount
	from          string
	to            []string
}

func (s *Session) AuthMechanisms() []string {
	return []string{sasl.Plain, sasl.Login}
}

func (s *Session) Auth(mech string) (sasl.Server, error) {
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			return s.authenticate(username, password)
		}), nil
	case sasl.Login:
		return sasl.NewLoginServer(func(username, password string) error {
			return s.authenticate(username, password)
		}), nil
	default:
		return nil, smtp.ErrAuthUnsupportedSecMech
	}
}

func (s *Session) authenticate(username, password string) error {
	cred, err := s.backend.db.GetAppCredentialByUsername(username)
	if err != nil || cred == nil {
		return errors.New("invalid credentials")
	}

	if !cred.IsActive {
		return errors.New("app credential is deactivated")
	}

	upstream, err := s.backend.db.GetUpstreamAccountByID(cred.UpstreamAccountID)
	if err != nil || upstream == nil {
		return errors.New("associated upstream account not found")
	}

	if !upstream.IsActive {
		return errors.New("associated upstream account is deactivated")
	}

	// Zero-Knowledge authentication & decryption
	if upstream.IsZeroKnowledge {
		// 1. Check RAM cache (2-minute TTL)
		masterPwd, found := crypto.GetCache().Get(cred.ID, "app")
		if !found {
			// Decrypt upstream master password using user-provided App Password
			decrypted, err := crypto.DecryptAESGCM(cred.EncryptedSMTPPasswordApp, password)
			if err != nil {
				return errors.New("invalid credentials")
			}
			// Verify hash against stored upstream verification hash
			if upstream.PasswordHash != "" && crypto.HashPassword(decrypted) != upstream.PasswordHash {
				return errors.New("invalid credentials")
			}
			masterPwd = decrypted
			// Store in RAM cache for fast subsequent email dispatches (bulk sends)
			crypto.GetCache().Set(cred.ID, "app", masterPwd, 2*time.Minute)
		}

		// Create transient upstream copy holding decrypted password for this session only
		transientUpstream := *upstream
		transientUpstream.Password = masterPwd
		s.upstream = &transientUpstream
	} else {
		// Standard authentication
		if cred.AppPassword != password && cred.AppPasswordHash != crypto.HashPassword(password) {
			return errors.New("invalid credentials")
		}
		s.upstream = upstream
	}

	s.appCredential = cred
	_ = s.backend.db.UpdateAppLastUsed(cred.ID)
	return nil
}

func (s *Session) Mail(from string, opts *smtp.MailOptions) error {
	if s.appCredential == nil {
		return &smtp.SMTPError{
			Code:    530,
			Message: "Authentication required",
		}
	}

	// Validate sender if allowed_from policy is configured
	if s.appCredential.AllowedFrom != "" {
		allowedList := strings.Split(s.appCredential.AllowedFrom, ",")
		matched := false
		trimmedFrom := strings.ToLower(strings.TrimSpace(from))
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
			return &smtp.SMTPError{
				Code:    550,
				Message: fmt.Sprintf("Sender <%s> is not allowed for this credential", from),
			}
		}
	}

	s.from = from
	return nil
}

func (s *Session) Rcpt(to string, opts *smtp.RcptOptions) error {
	if s.appCredential == nil {
		return &smtp.SMTPError{
			Code:    530,
			Message: "Authentication required",
		}
	}
	s.to = append(s.to, to)
	return nil
}

func (s *Session) Data(r io.Reader) error {
	if s.appCredential == nil {
		return &smtp.SMTPError{
			Code:    530,
			Message: "Authentication required",
		}
	}

	// Read email data
	var buf bytes.Buffer
	size, err := io.Copy(&buf, r)
	if err != nil {
		return err
	}

	rawBytes := buf.Bytes()

	// Parse subject & message-id from headers
	subject := "(No Subject)"
	messageID := ""
	if msg, err := mail.ReadMessage(bytes.NewReader(rawBytes)); err == nil {
		if sub := msg.Header.Get("Subject"); sub != "" {
			subject = sub
		}
		if mid := msg.Header.Get("Message-ID"); mid != "" {
			messageID = mid
		}
	}

	// Relay to upstream SMTP
	upstreamResp, relayErr := smtpout.SendRawMail(s.upstream, s.from, s.to, bytes.NewReader(rawBytes))

	// Record audit log
	status := "SUCCESS"
	errMsg := ""
	if relayErr != nil {
		status = "FAILED"
		errMsg = relayErr.Error()
	}

	emailLog := &model.EmailLog{
		UpstreamAccountID:   s.upstream.ID,
		UpstreamAccountName: s.upstream.Name,
		AppCredentialID:     s.appCredential.ID,
		AppCredentialName:   s.appCredential.Name,
		Protocol:            "SMTP",
		ClientIP:            s.clientIP,
		FromAddress:         s.from,
		ToAddresses:         strings.Join(s.to, ", "),
		Subject:             subject,
		Status:              status,
		ErrorMessage:        errMsg,
		UpstreamResponse:    upstreamResp,
		MessageID:           messageID,
		SizeBytes:           size,
		CreatedAt:           time.Now(),
	}

	_ = s.backend.db.CreateEmailLog(emailLog)

	if relayErr != nil {
		return &smtp.SMTPError{
			Code:    554,
			Message: fmt.Sprintf("Upstream relay failed: %v", relayErr),
		}
	}

	return nil
}

func (s *Session) Reset() {
	s.from = ""
	s.to = nil
}

func (s *Session) Logout() error {
	return nil
}

// StartSMTPServers starts the SMTP server listeners (Plain/STARTTLS on smtpPort and SSL/TLS on tlsPort)
func StartSMTPServers(db *storage.DB, cfg *config.Config) error {
	backend := NewBackend(db, cfg)

	var tlsCert *tls.Certificate
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err == nil {
			tlsCert = &cert
			log.Printf("[SMTP] Loaded TLS certificate from %s", cfg.TLSCertFile)
		} else {
			log.Printf("[SMTP] Warning: Could not load TLS certificate (%v). Operating without TLS.", err)
		}
	}

	// 1. Inbound SMTP on Port 2525 / 587 (Plain + STARTTLS)
	s := smtp.NewServer(backend)
	s.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.SMTPPort)
	s.Domain = cfg.SMTPDomain
	s.ReadTimeout = 30 * time.Second
	s.WriteTimeout = 30 * time.Second
	s.MaxMessageBytes = 25 * 1024 * 1024 // 25 MB max email size
	s.MaxRecipients = 50
	s.AllowInsecureAuth = cfg.SMTPAllowInsecureAuth

	if tlsCert != nil {
		s.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			ServerName:   cfg.SMTPDomain,
		}
	}

	go func() {
		log.Printf("[SMTP] Inbound SMTP server listening on %s (STARTTLS/Plain)", s.Addr)
		if err := s.ListenAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Fatalf("[SMTP] Plain/STARTTLS server failed: %v", err)
		}
	}()

	// 2. Inbound SMTP on Port 465 (Implicit TLS) if TLS certificate is available
	if tlsCert != nil && cfg.SMTPTLSPort > 0 {
		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			ServerName:   cfg.SMTPDomain,
		}

		tlsListener, err := tls.Listen("tcp", fmt.Sprintf("%s:%d", cfg.Host, cfg.SMTPTLSPort), tlsConfig)
		if err != nil {
			log.Printf("[SMTP] Failed to bind Implicit TLS listener on port %d: %v", cfg.SMTPTLSPort, err)
		} else {
			sTLS := smtp.NewServer(backend)
			sTLS.Domain = cfg.SMTPDomain
			sTLS.ReadTimeout = 30 * time.Second
			sTLS.WriteTimeout = 30 * time.Second
			sTLS.MaxMessageBytes = 25 * 1024 * 1024
			sTLS.AllowInsecureAuth = true // Safe because the entire socket is already TLS

			go func() {
				log.Printf("[SMTP] Inbound Implicit TLS SMTP server listening on %s:%d (Port 465 SSL/TLS)", cfg.Host, cfg.SMTPTLSPort)
				if err := sTLS.Serve(tlsListener); err != nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("[SMTP] Implicit TLS server stopped: %v", err)
				}
			}()
		}
	}

	return nil
}
