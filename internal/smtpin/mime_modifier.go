package smtpin

import (
	"bytes"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
)

// ApplyFromNameAndSignature modifies a raw RFC 822 email message to enforce App Credential's FromName and Signature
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
		fromRegex := regexp.MustCompile(`(?i)(^|\r?\n)From:\s*([^\r\n]+)`)
		if loc := fromRegex.FindStringSubmatchIndex(headerStr); len(loc) >= 6 {
			val := headerStr[loc[4]:loc[5]]
			emailAddr := val
			if parsed, err := mail.ParseAddress(val); err == nil {
				emailAddr = parsed.Address
			} else {
				emailAddr = strings.Trim(val, "<> ")
			}
			newFromHeader := fmt.Sprintf("From: \"%s\" <%s>", fromName, emailAddr)
			headerStr = headerStr[:loc[2]] + newFromHeader + headerStr[loc[3]:]
		}
	}

	// 2. Append Signature if configured
	if signature != "" {
		// Check Content-Type for multipart
		ctRegex := regexp.MustCompile(`(?i)Content-Type:\s*multipart/[^;]+;\s*boundary="?([^"\r\n;]+)"?`)
		matches := ctRegex.FindStringSubmatch(headerStr)

		if len(matches) >= 2 {
			boundary := matches[1]
			closingBoundary := "--" + boundary + "--"
			closingIndex := bytes.LastIndex(bodyBytes, []byte(closingBoundary))
			if closingIndex != -1 {
				// Inject plain text signature part right before the closing boundary
				var sigPart bytes.Buffer
				sigPart.WriteString("\r\n--" + boundary + "\r\n")
				sigPart.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
				sigPart.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
				sigPart.WriteString("-- \r\n" + signature + "\r\n")

				var newBody bytes.Buffer
				newBody.Write(bodyBytes[:closingIndex])
				newBody.Write(sigPart.Bytes())
				newBody.Write(bodyBytes[closingIndex:])
				bodyBytes = newBody.Bytes()
			} else {
				bodyBytes = append(bodyBytes, []byte("\r\n\r\n-- \r\n"+signature)...)
			}
		} else {
			// Plain email (text/plain or text/html without multipart)
			isHTML := strings.Contains(strings.ToLower(headerStr), "text/html")
			if isHTML {
				bodyBytes = append(bodyBytes, []byte("<br><br><div class=\"vdl-signature\">"+strings.ReplaceAll(signature, "\n", "<br>")+"</div>")...)
			} else {
				bodyBytes = append(bodyBytes, []byte("\r\n\r\n-- \r\n"+signature)...)
			}
		}
	}

	var finalResult bytes.Buffer
	finalResult.WriteString(headerStr)
	finalResult.WriteString(delimiter)
	finalResult.Write(bodyBytes)

	return finalResult.Bytes()
}
