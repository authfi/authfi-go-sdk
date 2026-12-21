package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/authfi/authfi-go-sdk/tpm"
)

const attestPath = "/apis/regional/v1/ai/agents/attest"

// replayTransport resends an accepted attest request once and prints how the platform answers.
// The request body is held in memory for that one resend.
type replayTransport struct {
	out  io.Writer
	once sync.Once
}

func (t *replayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	isAttest := req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, attestPath)
	if isAttest && req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || !isAttest || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	t.once.Do(func() {
		again, aerr := http.NewRequestWithContext(req.Context(), http.MethodPost, req.URL.String(), bytes.NewReader(body))
		if aerr != nil {
			return
		}
		again.Header = req.Header.Clone()
		r2, aerr := http.DefaultTransport.RoundTrip(again)
		if aerr != nil {
			fmt.Fprintln(t.out, "replay of attest: not answered")
			return
		}
		defer r2.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(r2.Body, 1<<20))
		if r2.StatusCode == http.StatusOK {
			fmt.Fprintln(t.out, "replay of attest: accepted")
			return
		}
		re := tpm.ParseRefusal(r2.StatusCode, raw)
		fmt.Fprintf(t.out, "replay of attest: refused %s %s\n", re.Code, re.Reason)
	})
	return resp, nil
}
