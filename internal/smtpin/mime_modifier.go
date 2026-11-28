package smtpin

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
)

// ApplyFromNameAndSignature modifies a raw RFC 822 / MIME email message to enforce App Credential's FromName and Signature
func ApplyFromNameAndSignature(raw []byte, fromName, signature string) []byte {
	if fromName == "" && signature == "" {
		return raw
	}

	// Separate headers and body
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	delimiter := "\r\n\r\n"
	delimiterLen := 4
	if headerEnd == -1 {
		headerEnd = bytes.Index(raw, []byte("\n\n"))
		delimiter = "\n\n"
		delimiterLen = 2
	}
	if headerEnd == -1 {
		return raw // Not a valid email structure
	}

	headerBytes := raw[:headerEnd]
	bodyBytes := raw[headerEnd+delimiterLen:]
	headerStr := string(headerBytes)

	// 1. Enforce From Name if configured
	if fromName != "" {
		headerStr = replaceFromHeader(headerStr, fromName)
	}

	// 2. Append Signature if configured
	if signature != "" {
		bodyBytes = injectSignature(headerStr, bodyBytes, signature)
	}

	var finalResult bytes.Buffer
	finalResult.WriteString(headerStr)
	finalResult.WriteString(delimiter)
	finalResult.Write(bodyBytes)

	return finalResult.Bytes()
}

func replaceFromHeader(headerStr, fromName string) string {
	fromName = strings.TrimSpace(fromName)
	if fromName == "" {
		return headerStr
	}

	lines := strings.Split(headerStr, "\n")
	var newLines []string
	inFrom := false

	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r")
		// Check for header folding (continuation line starting with space or tab)
		if inFrom && (strings.HasPrefix(trimmed, " ") || strings.HasPrefix(trimmed, "\t")) {
			// Skip old continuation lines of From
			continue
		}
		inFrom = false

		if strings.HasPrefix(strings.ToLower(trimmed), "from:") {
			inFrom = true
			fromVal := strings.TrimSpace(trimmed[5:])
			emailAddr := fromVal
			if parsed, err := mail.ParseAddress(fromVal); err == nil {
				emailAddr = parsed.Address
			} else {
				emailAddr = strings.Trim(fromVal, "<> ")
			}
			newFrom := "From: " + formatFromAddress(fromName, emailAddr)
			newLines = append(newLines, newFrom)
		} else {
			newLines = append(newLines, trimmed)
		}
	}

	return strings.Join(newLines, "\r\n")
}

func formatFromAddress(name, address string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "<" + address + ">"
	}
	// Check if name has non-ASCII characters
	hasNonASCII := false
	for i := 0; i < len(name); i++ {
		if name[i] > 127 {
			hasNonASCII = true
			break
		}
	}
	if hasNonASCII {
		return fmt.Sprintf("%s <%s>", mime.BEncoding.Encode("utf-8", name), address)
	}
	escaped := strings.ReplaceAll(name, `"`, `\"`)
	return fmt.Sprintf(`"%s" <%s>`, escaped, address)
}

func injectSignature(headerStr string, bodyBytes []byte, signature string) []byte {
	boundary := extractBoundary(headerStr)
	if boundary != "" {
		return injectSignatureIntoMultipart(bodyBytes, boundary, signature)
	}

	// Single part message
	ct := getHeaderValue(headerStr, "Content-Type")
	cte := getHeaderValue(headerStr, "Content-Transfer-Encoding")
	return injectSignatureIntoPart(bodyBytes, ct, cte, signature)
}

func extractBoundary(headers string) string {
	re := regexp.MustCompile(`(?i)boundary="?([^"\r\n;]+)"?`)
	matches := re.FindStringSubmatch(headers)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

func getHeaderValue(headers, key string) string {
	re := regexp.MustCompile(`(?i)(?:^|\r?\n)` + regexp.QuoteMeta(key) + `:\s*([^\r\n]+)`)
	matches := re.FindStringSubmatch(headers)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

func injectSignatureIntoMultipart(body []byte, boundary string, signature string) []byte {
	delimiter := []byte("--" + boundary)
	parts := bytes.Split(body, delimiter)
	if len(parts) < 2 {
		return body
	}

	// parts[0] is preamble.
	// parts[1] to parts[len-2] are body parts.
	// parts[len-1] is the closing part (starts with "--").
	for i := 1; i < len(parts)-1; i++ {
		partData := parts[i]
		// Each part starts with \r\n, then headers, then \r\n\r\n (or \n\n), then body
		pHeaderEnd := bytes.Index(partData, []byte("\r\n\r\n"))
		pDelimLen := 4
		if pHeaderEnd == -1 {
			pHeaderEnd = bytes.Index(partData, []byte("\n\n"))
			pDelimLen = 2
		}
		if pHeaderEnd == -1 {
			continue
		}

		partHeaders := string(partData[:pHeaderEnd])
		partBody := partData[pHeaderEnd+pDelimLen:]

		// If this part is a nested multipart, recurse!
		innerBoundary := extractBoundary(partHeaders)
		if innerBoundary != "" {
			newInnerBody := injectSignatureIntoMultipart(partBody, innerBoundary, signature)
			var buf bytes.Buffer
			buf.WriteString(partHeaders)
			buf.WriteString("\r\n\r\n")
			buf.Write(newInnerBody)
			parts[i] = buf.Bytes()
			continue
		}

		partCT := getHeaderValue(partHeaders, "Content-Type")
		partCTE := getHeaderValue(partHeaders, "Content-Transfer-Encoding")

		newPartBody := injectSignatureIntoPart(partBody, partCT, partCTE, signature)
		var buf bytes.Buffer
		buf.WriteString(partHeaders)
		buf.WriteString("\r\n\r\n")
		buf.Write(newPartBody)
		parts[i] = buf.Bytes()
	}

	return bytes.Join(parts, delimiter)
}

func injectSignatureIntoPart(partBody []byte, ct, cte, signature string) []byte {
	ctLower := strings.ToLower(ct)
	isHTML := strings.Contains(ctLower, "text/html")
	isText := strings.Contains(ctLower, "text/plain") || ct == ""

	if !isHTML && !isText {
		// Not a text or HTML part (e.g. image, pdf, attachment) -> do not modify!
		return partBody
	}

	decoded, err := decodeMIMEBody(partBody, cte)
	if err != nil {
		// If decode failed, don't corrupt it
		return partBody
	}

	if isHTML {
		htmlSig := fmt.Sprintf("<br><br><div class=\"vdl-signature\">%s</div>", strings.ReplaceAll(signature, "\n", "<br>"))
		// If </body> exists, insert before </body>
		bodyIdx := bytes.LastIndex(bytes.ToLower(decoded), []byte("</body>"))
		if bodyIdx != -1 {
			var b bytes.Buffer
			b.Write(decoded[:bodyIdx])
			b.WriteString(htmlSig)
			b.Write(decoded[bodyIdx:])
			decoded = b.Bytes()
		} else {
			decoded = append(decoded, []byte(htmlSig)...)
		}
	} else {
		plainSig := "\r\n\r\n-- \r\n" + signature + "\r\n"
		decoded = append(decoded, []byte(plainSig)...)
	}

	return encodeMIMEBody(decoded, cte)
}

func decodeMIMEBody(data []byte, cte string) ([]byte, error) {
	cte = strings.ToLower(strings.TrimSpace(cte))
	switch cte {
	case "base64":
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, string(data))
		return base64.StdEncoding.DecodeString(clean)
	case "quoted-printable":
		r := quotedprintable.NewReader(bytes.NewReader(data))
		return io.ReadAll(r)
	default:
		return data, nil
	}
}

func encodeMIMEBody(data []byte, cte string) []byte {
	cte = strings.ToLower(strings.TrimSpace(cte))
	switch cte {
	case "base64":
		encoded := base64.StdEncoding.EncodeToString(data)
		var buf bytes.Buffer
		for len(encoded) > 76 {
			buf.WriteString(encoded[:76])
			buf.WriteString("\r\n")
			encoded = encoded[76:]
		}
		if len(encoded) > 0 {
			buf.WriteString(encoded)
			buf.WriteString("\r\n")
		}
		return buf.Bytes()
	case "quoted-printable":
		var buf bytes.Buffer
		w := quotedprintable.NewWriter(&buf)
		_, _ = w.Write(data)
		_ = w.Close()
		return buf.Bytes()
	default:
		return data
	}
}

// ExtractBody extracts the plain text and/or HTML body from a raw RFC 822 email message
func ExtractBody(raw []byte) (bodyText, bodyHTML string) {
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	delimiterLen := 4
	if headerEnd == -1 {
		headerEnd = bytes.Index(raw, []byte("\n\n"))
		delimiterLen = 2
	}
	if headerEnd == -1 {
		return string(raw), ""
	}

	headerStr := string(raw[:headerEnd])
	bodyBytes := raw[headerEnd+delimiterLen:]

	boundary := extractBoundary(headerStr)
	if boundary != "" {
		return extractMultipartBody(bodyBytes, boundary)
	}

	ct := getHeaderValue(headerStr, "Content-Type")
	cte := getHeaderValue(headerStr, "Content-Transfer-Encoding")
	decoded, err := decodeMIMEBody(bodyBytes, cte)
	if err != nil {
		decoded = bodyBytes
	}

	ctLower := strings.ToLower(ct)
	if strings.Contains(ctLower, "text/html") {
		bodyHTML = limitBodyLength(string(decoded))
	} else {
		bodyText = limitBodyLength(string(decoded))
	}
	return bodyText, bodyHTML
}

func extractMultipartBody(body []byte, boundary string) (bodyText, bodyHTML string) {
	delimiter := []byte("--" + boundary)
	parts := bytes.Split(body, delimiter)
	if len(parts) < 2 {
		return limitBodyLength(string(body)), ""
	}

	for i := 1; i < len(parts)-1; i++ {
		partData := parts[i]
		pHeaderEnd := bytes.Index(partData, []byte("\r\n\r\n"))
		pDelimLen := 4
		if pHeaderEnd == -1 {
			pHeaderEnd = bytes.Index(partData, []byte("\n\n"))
			pDelimLen = 2
		}
		if pHeaderEnd == -1 {
			continue
		}

		partHeaders := string(partData[:pHeaderEnd])
		partBody := partData[pHeaderEnd+pDelimLen:]

		innerBoundary := extractBoundary(partHeaders)
		if innerBoundary != "" {
			subText, subHTML := extractMultipartBody(partBody, innerBoundary)
			if bodyText == "" && subText != "" {
				bodyText = subText
			}
			if bodyHTML == "" && subHTML != "" {
				bodyHTML = subHTML
			}
			continue
		}

		partCT := getHeaderValue(partHeaders, "Content-Type")
		partCTE := getHeaderValue(partHeaders, "Content-Transfer-Encoding")
		decoded, err := decodeMIMEBody(partBody, partCTE)
		if err != nil {
			decoded = partBody
		}

		ctLower := strings.ToLower(partCT)
		if strings.Contains(ctLower, "text/html") {
			if bodyHTML == "" {
				bodyHTML = limitBodyLength(string(decoded))
			}
		} else if strings.Contains(ctLower, "text/plain") || partCT == "" {
			if bodyText == "" {
				bodyText = limitBodyLength(string(decoded))
			}
		}
	}
	return bodyText, bodyHTML
}

func limitBodyLength(s string) string {
	maxLen := 200000 // 200 KB
	if len(s) > maxLen {
		return s[:maxLen] + "\n... [truncated]"
	}
	return s
}
