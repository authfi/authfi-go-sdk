package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/authfi/authfi-go-sdk"
)

// minSecret is the shortest sent value taken out of an answer: shorter ones are words, not credentials.
const minSecret = 6

var secretHeaders = []string{"Authorization", headerDPoP, headerAttestation, headerPoP, "Cookie"}

// sentValues is every value req sent that an answer could repeat.
func sentValues(req *http.Request) []string {
	var values []string
	for _, name := range secretHeaders {
		if v := req.Header.Get(name); v != "" {
			values = append(values, v, v[strings.IndexByte(v, ' ')+1:])
		}
	}
	if req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			raw, _ := io.ReadAll(io.LimitReader(body, maxReply))
			var fields map[string]any
			if json.Unmarshal(raw, &fields) == nil {
				for _, v := range fields {
					if s, ok := v.(string); ok {
						values = append(values, s)
					}
				}
			} else if form, err := url.ParseQuery(string(raw)); err == nil {
				for _, v := range form {
					values = append(values, v...)
				}
			}
		}
	}
	kept := values[:0]
	for _, v := range values {
		if len(v) >= minSecret {
			kept = append(kept, v)
		}
	}
	return kept
}

// answerLine is what an error answer said, safe to put in an error: for a status of 400 or more, its
// first line with everything req sent and every token taken out; a JSON answer is only named.
func answerLine(status int, body []byte, req *http.Request) string {
	trimmed := bytes.TrimSpace(body)
	if status < 400 || len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '{' || trimmed[0] == '[' || json.Valid(trimmed) {
		return "a JSON answer"
	}
	line, _, _ := strings.Cut(authfi.Scrub(string(trimmed), sentValues(req)...), "\n")
	line = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, line))
	if runes := []rune(line); len(runes) > 200 {
		line = string(runes[:200])
	}
	return line
}

const stoppedWords = "the request was stopped in front of AuthFi, before it reached the service"

// rayShape is what a reference must look like to be quoted: it comes from a header and goes into logs.
var rayShape = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// stoppedInFront is what to tell a developer about a 403 that is a web page from the network in front
// of AuthFi; empty for any other answer. AuthFi puts X-Request-Id on its own answers, including a
// model provider's page it passes on.
func stoppedInFront(status int, h http.Header) string {
	ray := h.Get("Cf-Ray")
	media, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	if status != http.StatusForbidden || ray == "" || h.Get("X-Request-Id") != "" ||
		!strings.EqualFold(strings.TrimSpace(media), "text/html") {
		return ""
	}
	if !rayShape.MatchString(ray) {
		return stoppedWords
	}
	return stoppedWords + "; reference " + ray
}

func orElse(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
