//go:build tpmreplay

package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/authfi/authfi-go-sdk/agent"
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

// replayFlag adds --test-replay, a verification aid built in only with the tpmreplay tag: after
// the platform accepts the request the same request is sent once more and only the refusal is
// printed. Nothing is kept.
func replayFlag(fs *flag.FlagSet, what string) *bool {
	return fs.Bool("test-replay", false, "verification aid: resend the same "+what+" request once and print only the refusal")
}

func enableFinishReplay(out io.Writer) {
	tpm.SetFinishReplay(func(result string) { fmt.Fprintln(out, "replay of finish:", result) })
}

func replayOption(out io.Writer) agent.Option {
	return agent.WithHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: &replayTransport{out: out}})
}
