package smtpin

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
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
		return nil, smtp.ErrAuthUnsupported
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
			// Decrypt upstream master password using user-provided App Password (Envelope Encryption or Legacy)
			decrypted, err := crypto.ResolveMasterPassword(
				upstream.IsZeroKnowledge,
				upstream.Password,
				upstream.PasswordHash,
				upstream.EncryptedPassword,
				cred.EncryptedSMTPPasswordApp,
				password,
			)
			if err != nil {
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
	_, err := io.Copy(&buf, r)
	if err != nil {
		return err
	}

	rawBytes := buf.Bytes()

	// Apply From Name and Signature from App Credential if configured
	if s.appCredential != nil && (s.appCredential.FromName != "" || s.appCredential.Signature != "") {
		rawBytes = ApplyFromNameAndSignature(rawBytes, s.appCredential.FromName, s.appCredential.Signature)
	}

	// Parse subject & message-id from headers
	subject := "(No Subject)"
	messageID := ""
	if msg, err := mail.ReadMessage(bytes.NewReader(rawBytes)); err == nil {
		if sub := msg.Header.Get("Subject"); sub != "" {
			if decoded, err := (&mime.WordDecoder{}).DecodeHeader(sub); err == nil {
				subject = decoded
			} else {
				subject = sub
			}
		}
		if mid := msg.Header.Get("Message-ID"); mid != "" {
			messageID = mid
		}
	}

	bodyText, bodyHTML := ExtractBody(rawBytes)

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
		BodyText:            bodyText,
		BodyHTML:            bodyHTML,
		Status:              status,
		ErrorMessage:        errMsg,
		UpstreamResponse:    upstreamResp,
		MessageID:           messageID,
		SizeBytes:           int64(len(rawBytes)),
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

func generateSelfSignedCert(domain string) (*tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)
	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"VDL Email Gateway"},
			CommonName:   domain,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{domain, "localhost"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}

	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}
	return &cert, nil
}

// StartSMTPServers starts the SMTP server listeners (Port 587 Submission, Port 465 Implicit TLS, and Port 2525 fallback)
func StartSMTPServers(db *storage.DB, cfg *config.Config) error {
	backend := NewBackend(db, cfg)

	var tlsCert *tls.Certificate
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err == nil {
			tlsCert = &cert
			log.Printf("[SMTP] Loaded TLS certificate from %s", cfg.TLSCertFile)
		} else {
			log.Printf("[SMTP] Warning: Could not load configured TLS certificate (%v). Generating self-signed TLS fallback...", err)
		}
	}

	// Always guarantee a valid TLS certificate so STARTTLS and Port 465 NEVER fail or hang
	if tlsCert == nil {
		cert, err := generateSelfSignedCert(cfg.SMTPDomain)
		if err == nil {
			tlsCert = cert
			log.Printf("[SMTP] Generated in-memory self-signed TLS certificate for domain '%s'", cfg.SMTPDomain)
		} else {
			log.Printf("[SMTP] Error: Failed generating self-signed TLS certificate: %v", err)
		}
	}

	var tlsConfig *tls.Config
	if tlsCert != nil {
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{*tlsCert},
			ServerName:   cfg.SMTPDomain,
		}
	}

	// 1. Inbound SMTP on Primary Submission Port (Default: 587 - Standard STARTTLS & Plain RFC 6409)
	s587 := smtp.NewServer(backend)
	s587.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.SMTPPort)
	s587.Domain = cfg.SMTPDomain
	s587.ReadTimeout = 30 * time.Second
	s587.WriteTimeout = 30 * time.Second
	s587.MaxMessageBytes = 25 * 1024 * 1024
	s587.MaxRecipients = 50
	s587.AllowInsecureAuth = cfg.SMTPAllowInsecureAuth
	s587.TLSConfig = tlsConfig

	go func() {
		log.Printf("[SMTP] Inbound Submission SMTP server listening on %s (Port %d STARTTLS / Plain)", s587.Addr, cfg.SMTPPort)
		if err := s587.ListenAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[SMTP] Submission server (Port %d) error: %v", cfg.SMTPPort, err)
		}
	}()

	// 2. Inbound SMTP on Port 465 (Standard Implicit SSL/TLS - RFC 8314)
	if cfg.SMTPTLSPort > 0 && tlsConfig != nil {
		s465 := smtp.NewServer(backend)
		s465.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.SMTPTLSPort)
		s465.Domain = cfg.SMTPDomain
		s465.ReadTimeout = 30 * time.Second
		s465.WriteTimeout = 30 * time.Second
		s465.MaxMessageBytes = 25 * 1024 * 1024
		s465.AllowInsecureAuth = true // Safe because the entire underlying transport is direct SSL/TLS
		s465.TLSConfig = tlsConfig

		go func() {
			log.Printf("[SMTP] Inbound SMTPS server listening on %s (Port %d Implicit SSL/TLS)", s465.Addr, cfg.SMTPTLSPort)
			if err := s465.ListenAndServeTLS(); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("[SMTP] Implicit TLS server (Port %d) error: %v", cfg.SMTPTLSPort, err)
			}
		}()
	}

	// 3. Inbound SMTP on Port 2525 (Alternative Port if configured and distinct from 587)
	if cfg.SMTPAltPort > 0 && cfg.SMTPAltPort != cfg.SMTPPort && cfg.SMTPAltPort != cfg.SMTPTLSPort {
		s2525 := smtp.NewServer(backend)
		s2525.Addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.SMTPAltPort)
		s2525.Domain = cfg.SMTPDomain
		s2525.ReadTimeout = 30 * time.Second
		s2525.WriteTimeout = 30 * time.Second
		s2525.MaxMessageBytes = 25 * 1024 * 1024
		s2525.AllowInsecureAuth = cfg.SMTPAllowInsecureAuth
		s2525.TLSConfig = tlsConfig

		go func() {
			log.Printf("[SMTP] Inbound Alternative SMTP server listening on %s (Port %d STARTTLS / Plain)", s2525.Addr, cfg.SMTPAltPort)
			if err := s2525.ListenAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("[SMTP] Alternative server (Port %d) error: %v", cfg.SMTPAltPort, err)
			}
		}()
	}

	return nil
}
