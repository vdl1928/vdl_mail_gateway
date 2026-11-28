package smtpout

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/vdl/vdl_mail_gateway/internal/model"
)

// LoginAuth implements smtp.Auth for the LOGIN SASL mechanism (common for Outlook, Zimbra, etc.)
type loginAuth struct {
	username, password string
}

func LoginAuth(username, password string) smtp.Auth {
	return &loginAuth{username, password}
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", []byte{}, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		switch string(fromServer) {
		case "Username:", "username:":
			return []byte(a.username), nil
		case "Password:", "password:":
			return []byte(a.password), nil
		default:
			// Some servers send localized or base64 prompts
			str := strings.ToLower(string(fromServer))
			if strings.Contains(str, "user") {
				return []byte(a.username), nil
			} else if strings.Contains(str, "pass") {
				return []byte(a.password), nil
			}
			return nil, fmt.Errorf("unknown LOGIN challenge: %s", string(fromServer))
		}
	}
	return nil, nil
}

// DialUpstream establishes a connection to the upstream SMTP server according to encryption mode
func DialUpstream(acc *model.UpstreamAccount) (*smtp.Client, error) {
	addr := fmt.Sprintf("%s:%d", acc.Host, acc.Port)
	tlsConfig := &tls.Config{
		ServerName: acc.Host,
	}

	encryption := strings.ToUpper(strings.TrimSpace(acc.Encryption))
	if encryption == "" {
		if acc.Port == 465 {
			encryption = "TLS"
		} else {
			encryption = "STARTTLS"
		}
	}

	var conn net.Conn
	var err error

	timeout := 15 * time.Second

	switch encryption {
	case "TLS", "SSL":
		// Direct SSL/TLS (Implicit TLS)
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("tls dial failed (%s): %w", addr, err)
		}
		client, err := smtp.NewClient(conn, acc.Host)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("smtp handshake failed: %w", err)
		}
		return client, nil

	case "STARTTLS":
		conn, err = net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, fmt.Errorf("tcp dial failed (%s): %w", addr, err)
		}
		client, err := smtp.NewClient(conn, acc.Host)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("smtp handshake failed: %w", err)
		}

		// Check if STARTTLS is supported
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsConfig); err != nil {
				client.Close()
				return nil, fmt.Errorf("starttls failed: %w", err)
			}
		}
		return client, nil

	default: // "NONE" / Plain
		conn, err = net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, fmt.Errorf("tcp dial failed (%s): %w", addr, err)
		}
		client, err := smtp.NewClient(conn, acc.Host)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("smtp handshake failed: %w", err)
		}
		return client, nil
	}
}

// AuthenticateClient tries PLAIN and falls back to LOGIN auth
func AuthenticateClient(client *smtp.Client, acc *model.UpstreamAccount) error {
	if acc.Username == "" && acc.Password == "" {
		return nil // No auth required for upstream
	}

	// Try PLAIN first
	authPlain := smtp.PlainAuth("", acc.Username, acc.Password, acc.Host)
	err := client.Auth(authPlain)
	if err == nil {
		return nil
	}

	// If PLAIN failed, try LOGIN
	authLogin := LoginAuth(acc.Username, acc.Password)
	if errLogin := client.Auth(authLogin); errLogin == nil {
		return nil
	}

	return fmt.Errorf("authentication failed: %w", err)
}

// SendRawMail relays a raw RFC822 email message to the upstream SMTP server
func SendRawMail(acc *model.UpstreamAccount, from string, to []string, rawData io.Reader) (string, error) {
	if len(to) == 0 {
		return "", errors.New("no recipients specified")
	}

	client, err := DialUpstream(acc)
	if err != nil {
		return "", err
	}
	defer client.Close()

	if err := AuthenticateClient(client, acc); err != nil {
		return "", err
	}

	sender := from
	if sender == "" {
		sender = acc.DefaultFrom
	}

	if err := client.Mail(sender); err != nil {
		return "", fmt.Errorf("mail from <%s> failed: %w", sender, err)
	}

	for _, recipient := range to {
		recipient = strings.TrimSpace(recipient)
		if recipient == "" {
			continue
		}
		if err := client.Rcpt(recipient); err != nil {
			return "", fmt.Errorf("rcpt to <%s> failed: %w", recipient, err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return "", fmt.Errorf("data command failed: %w", err)
	}

	if _, err := io.Copy(w, rawData); err != nil {
		_ = w.Close()
		return "", fmt.Errorf("failed writing email body: %w", err)
	}

	if err := w.Close(); err != nil {
		return "", fmt.Errorf("data close failed: %w", err)
	}

	_ = client.Quit()
	return "250 OK queued by upstream", nil
}

// TestConnection verifies that connection and authentication with upstream succeed
func TestConnection(acc *model.UpstreamAccount) error {
	client, err := DialUpstream(acc)
	if err != nil {
		return err
	}
	defer client.Close()

	if err := AuthenticateClient(client, acc); err != nil {
		return err
	}

	_ = client.Quit()
	return nil
}
