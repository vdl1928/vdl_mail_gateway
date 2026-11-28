package api

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/vdl/vdl_mail_gateway/internal/model"
)

// BuildMIMEMessage constructs a compliant RFC 2822 / MIME message from SendEmailRequest
func BuildMIMEMessage(req *model.SendEmailRequest) ([]byte, string, error) {
	var buf bytes.Buffer
	messageID := fmt.Sprintf("<%s@%s>", uuid.New().String(), "vdl-gateway")

	// Headers
	buf.WriteString(fmt.Sprintf("From: %s\r\n", req.From))
	buf.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(req.To, ", ")))
	if len(req.Cc) > 0 {
		buf.WriteString(fmt.Sprintf("Cc: %s\r\n", strings.Join(req.Cc, ", ")))
	}
	if req.ReplyTo != "" {
		buf.WriteString(fmt.Sprintf("Reply-To: %s\r\n", req.ReplyTo))
	}
	buf.WriteString(fmt.Sprintf("Subject: %s\r\n", req.Subject))
	buf.WriteString(fmt.Sprintf("Date: %s\r\n", time.Now().Format(time.RFC1123Z)))
	buf.WriteString(fmt.Sprintf("Message-ID: %s\r\n", messageID))
	buf.WriteString("MIME-Version: 1.0\r\n")

	// Custom Headers
	for k, v := range req.Headers {
		buf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}

	// Mixed boundary for body + attachments
	hasAttachments := len(req.Attachments) > 0
	hasBothTextAndHTML := req.Text != "" && req.HTML != ""

	if !hasAttachments && !hasBothTextAndHTML {
		// Simple text or simple HTML
		if req.HTML != "" {
			buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
			buf.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
			buf.WriteString(req.HTML)
		} else {
			buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
			buf.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
			buf.WriteString(req.Text)
		}
		return buf.Bytes(), messageID, nil
	}

	mixedWriter := multipart.NewWriter(&buf)
	buf.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%s\r\n\r\n", mixedWriter.Boundary()))

	// Body Part (Alternative if both text and html exist, or plain/html if only one)
	if hasBothTextAndHTML {
		altHeader := make(textproto.MIMEHeader)
		altWriter := multipart.NewWriter(&bytes.Buffer{})
		altHeader.Set("Content-Type", fmt.Sprintf("multipart/alternative; boundary=%s", altWriter.Boundary()))
		bodyPart, err := mixedWriter.CreatePart(altHeader)
		if err != nil {
			return nil, "", err
		}

		altBuf := bytes.NewBuffer(nil)
		altW := multipart.NewWriter(altBuf)

		// Text part
		textHeader := make(textproto.MIMEHeader)
		textHeader.Set("Content-Type", "text/plain; charset=UTF-8")
		textPart, _ := altW.CreatePart(textHeader)
		_, _ = textPart.Write([]byte(req.Text))

		// HTML part
		htmlHeader := make(textproto.MIMEHeader)
		htmlHeader.Set("Content-Type", "text/html; charset=UTF-8")
		htmlPart, _ := altW.CreatePart(htmlHeader)
		_, _ = htmlPart.Write([]byte(req.HTML))

		_ = altW.Close()
		_, _ = bodyPart.Write(altBuf.Bytes())
	} else if req.HTML != "" {
		htmlHeader := make(textproto.MIMEHeader)
		htmlHeader.Set("Content-Type", "text/html; charset=UTF-8")
		part, err := mixedWriter.CreatePart(htmlHeader)
		if err != nil {
			return nil, "", err
		}
		_, _ = part.Write([]byte(req.HTML))
	} else {
		textHeader := make(textproto.MIMEHeader)
		textHeader.Set("Content-Type", "text/plain; charset=UTF-8")
		part, err := mixedWriter.CreatePart(textHeader)
		if err != nil {
			return nil, "", err
		}
		_, _ = part.Write([]byte(req.Text))
	}

	// Attachments
	for _, att := range req.Attachments {
		attHeader := make(textproto.MIMEHeader)
		contentType := att.ContentType
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		attHeader.Set("Content-Type", fmt.Sprintf("%s; name=\"%s\"", contentType, att.Filename))
		attHeader.Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", att.Filename))
		attHeader.Set("Content-Transfer-Encoding", "base64")

		part, err := mixedWriter.CreatePart(attHeader)
		if err != nil {
			return nil, "", err
		}

		// Clean base64 data and write in 76-character wrapped lines
		rawBase64 := strings.ReplaceAll(att.Base64Data, "\n", "")
		rawBase64 = strings.ReplaceAll(rawBase64, "\r", "")

		// Verify it's valid base64
		if _, err := base64.StdEncoding.DecodeString(rawBase64); err != nil {
			return nil, "", fmt.Errorf("invalid base64 in attachment %s: %w", att.Filename, err)
		}

		for i := 0; i < len(rawBase64); i += 76 {
			end := i + 76
			if end > len(rawBase64) {
				end = len(rawBase64)
			}
			_, _ = part.Write([]byte(rawBase64[i:end] + "\r\n"))
		}
	}

	_ = mixedWriter.Close()
	return buf.Bytes(), messageID, nil
}
