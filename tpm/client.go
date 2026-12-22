package tpm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	enrolPath     = "/apis/regional/v1/machines/enrol/"
	maxReplyBytes = 1 << 20
)

var codeRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,24}$`)
var reasonRE = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)

// RefusedError is the platform's refusal of an enrolment step. It carries the status, the error
// code and the stable reason (for example token_used or certify_stale), never the platform's text.
type RefusedError struct {
	Status int
	Code   string
	Reason string
}

func (e *RefusedError) Error() string {
	switch {
	case e.Reason != "" && e.Code != "":
		return fmt.Sprintf("tpm: enrolment refused (%s): %s", e.Code, e.Reason)
	case e.Reason != "":
		return "tpm: enrolment refused: " + e.Reason
	}
	return fmt.Sprintf("tpm: the platform answered %d", e.Status)
}

// client talks to the three public enrolment doors of one project.
type client struct {
	base string
	http *http.Client
}

func newClient(issuer string, hc *http.Client) (*client, error) {
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return nil, errors.New("tpm: the issuer is the project's own https address, for example https://acme.authfi.io")
	}
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}
	// A redirect would carry the enrolment token or status secret to wherever it points: refuse
	// every one, whatever client was supplied.
	own := *hc
	own.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("the platform answered a redirect")
	}
	return &client{base: u.Scheme + "://" + u.Host, http: &own}, nil
}

func (c *client) post(ctx context.Context, step string, status int, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return errors.New("tpm: the request could not be encoded")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+enrolPath+step, bytes.NewReader(raw))
	if err != nil {
		return errors.New("tpm: bad address")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &unreachableError{step: step, err: errors.Unwrap(err)}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return fmt.Errorf("tpm: the answer to %s could not be read", step)
	}
	if resp.StatusCode != status {
		return refusal(resp.StatusCode, body)
	}
	if json.Unmarshal(body, out) != nil {
		return fmt.Errorf("tpm: the answer to %s is not understood", step)
	}
	return nil
}

// ParseRefusal reads a platform refusal from its status and body, keeping only a code and a
// reason of the expected shape.
func ParseRefusal(status int, body []byte) *RefusedError { return refusal(status, body) }

// refusal reads the kernel error envelope, accepting the code and reason at the top level or under
// "error". Only values of the expected shape are kept.
func refusal(status int, body []byte) *RefusedError {
	var env struct {
		Code   string `json:"code"`
		Reason string `json:"reason"`
		Error  *struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &env)
	code, reason := env.Code, env.Reason
	if env.Error != nil {
		if code == "" {
			code = env.Error.Code
		}
		if reason == "" {
			reason = env.Error.Reason
		}
	}
	e := &RefusedError{Status: status}
	if codeRE.MatchString(code) {
		e.Code = code
	}
	if reasonRE.MatchString(reason) {
		e.Reason = reason
	}
	return e
}

// unreachableError is a failure to reach the platform: nothing was decided, so a caller may try again.
type unreachableError struct {
	step string
	err  error
}

func (e *unreachableError) Error() string {
	return fmt.Sprintf("tpm: the platform could not be reached for %s: %v", e.step, e.err)
}

func (e *unreachableError) Unwrap() error { return e.err }

// isLoopback reports whether host is this machine, the one place a plain http address is allowed.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
