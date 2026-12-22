// Command authfi-machine enrols this machine with a verified TPM and proves it can sign in.
//
//	authfi-machine enrol --issuer https://acme.authfi.io      (token in AUTHFI_ENROL_TOKEN or --token-file)
//	authfi-machine status
//	authfi-machine fingerprints
//	authfi-machine attest-and-call --issuer ... --agent-id agt_... --url https://api.example.com/ping
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/authfi/authfi-go-sdk/agent"
	"github.com/authfi/authfi-go-sdk/tpm"
)

const usage = `usage: authfi-machine <command> [flags]

commands:
  enrol            enrol this machine and wait for a person to approve it
  status           ask the platform for the machine's state
  fingerprints     print the EK, AK and key fingerprints the approver compares
  attest-and-call  attest as an agent with the TPM key, call a URL, print the status line and claims

enrol and attest-and-call take --test-replay, a verification aid: after a request is accepted the same request
is sent once more and only the platform's refusal is printed. Nothing is kept.
`

// env is everything the command takes from outside, so a test can supply it.
type env struct {
	get    func(string) string
	open   func() (tpm.Device, error)
	stdout io.Writer
	stderr io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	e := env{get: os.Getenv, open: tpm.Open, stdout: os.Stdout, stderr: os.Stderr}
	os.Exit(run(ctx, os.Args[1:], e))
}

func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "enrol":
		err = cmdEnrol(ctx, args[1:], e)
	case "status":
		err = cmdStatus(ctx, args[1:], e)
	case "fingerprints":
		err = cmdFingerprints(args[1:], e)
	case "attest-and-call":
		err = cmdAttest(ctx, args[1:], e)
	case "help", "-h", "--help":
		fmt.Fprint(e.stdout, usage)
		return 0
	default:
		fmt.Fprintf(e.stderr, "authfi-machine: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(e.stderr, "authfi-machine:", err)
		return 1
	}
	return 0
}

func flags(name string, e env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

func cmdEnrol(ctx context.Context, args []string, e env) error {
	fs := flags("enrol", e)
	issuer := fs.String("issuer", e.get("AUTHFI_ISSUER"), "the project's own address")
	tokenFile := fs.String("token-file", "", "a file holding the enrolment token (default: AUTHFI_ENROL_TOKEN)")
	state := fs.String("state", tpm.DefaultStatePath(), "where the machine's blobs are kept")
	software := fs.Bool("software", false, "enrol a host with no TPM as a software machine")
	noWait := fs.Bool("no-wait", false, "return once the request is pending")
	hostname := fs.String("hostname", "", "the name shown to the approver (default: this host's)")
	poll := fs.Duration("poll", 5*time.Second, "how often to ask for the decision")
	replay := fs.Bool("test-replay", false, "verification aid: resend the same finish request once and print only the refusal")
	chainFile := fs.String("ek-chain-file", "", "PEM file of the EK certificate's intermediates, for a host with no outbound access")
	allowPrivate := fs.Bool("allow-private-aia", false, "fetch the EK certificate's issuers from private addresses (an internal PKI)")
	noFetch := fs.Bool("no-chain-fetch", false, "do not fetch the EK certificate's issuers from their CA Issuers addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token, err := readToken(*tokenFile, e)
	if err != nil {
		return err
	}
	cfg := tpm.EnrolConfig{Issuer: *issuer, Token: token, StatePath: *state, Hostname: *hostname, Software: *software,
		NoWait: *noWait, PollInterval: *poll, EKChainFile: *chainFile, NoChainFetch: *noFetch, AllowPrivateAIA: *allowPrivate,
		OnWarning: func(s string) { fmt.Fprintln(e.stderr, s) }}
	if !*software {
		dev, err := e.open()
		if err != nil {
			return fmt.Errorf("%w (a host with no TPM can enrol with --software)", err)
		}
		cfg.Device = dev
	}
	if *replay {
		cfg.ReplayFinish = func(result string) { fmt.Fprintln(e.stdout, "replay of finish:", result) }
	}
	cfg.OnPending = func(fp tpm.Fingerprints) {
		fmt.Fprintln(e.stdout, "The request is pending. A person approves it in the console after comparing:")
		printFingerprints(e.stdout, fp)
	}
	m, err := tpm.Enrol(ctx, cfg)
	if err != nil {
		return err
	}
	defer m.Close()
	fmt.Fprintf(e.stdout, "machine %s: %s (custody %s)\n", m.ID(), m.State(), m.Custody())
	return nil
}

func readToken(file string, e env) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", errors.New("the token file cannot be read")
		}
		return strings.TrimSpace(string(b)), nil
	}
	if t := strings.TrimSpace(e.get("AUTHFI_ENROL_TOKEN")); t != "" {
		return t, nil
	}
	return "", errors.New("the enrolment token is required: set AUTHFI_ENROL_TOKEN or use --token-file")
}

func printFingerprints(w io.Writer, fp tpm.Fingerprints) {
	if fp.EK != "" {
		fmt.Fprintf(w, "  EK   %s\n", tpm.Group(fp.EK))
	}
	if fp.AK != "" {
		fmt.Fprintf(w, "  AK   %s\n", tpm.Group(fp.AK))
	}
	fmt.Fprintf(w, "  key  %s\n", fp.Key)
}

func cmdStatus(ctx context.Context, args []string, e env) error {
	fs := flags("status", e)
	state := fs.String("state", tpm.DefaultStatePath(), "where the machine's blobs are kept")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := tpm.Inspect(*state, nil)
	if err != nil {
		return err
	}
	st, err := m.Refresh(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "machine %s: %s (custody %s, EK trust %s)\n", m.ID(), st, m.Custody(), m.EKTrust())
	return nil
}

func cmdFingerprints(args []string, e env) error {
	fs := flags("fingerprints", e)
	state := fs.String("state", tpm.DefaultStatePath(), "where the machine's blobs are kept")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := tpm.Inspect(*state, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "machine %s\n", m.ID())
	printFingerprints(e.stdout, m.Fingerprints())
	return nil
}

func cmdAttest(ctx context.Context, args []string, e env) error {
	fs := flags("attest-and-call", e)
	issuer := fs.String("issuer", e.get("AUTHFI_ISSUER"), "the project's own address")
	agentID := fs.String("agent-id", e.get("AUTHFI_AGENT_ID"), "the agent bound to this machine (agt_...)")
	state := fs.String("state", tpm.DefaultStatePath(), "where the machine's blobs are kept")
	target := fs.String("url", "", "the URL to call with the agent's DPoP-bound token")
	version := fs.Int("config-version", 0, "the approved configuration version")
	digest := fs.String("config-digest", "", "the approved configuration digest (sha256:...)")
	observe := fs.Bool("observe", false, "ask to be observed instead of naming a configuration")
	replay := fs.Bool("test-replay", false, "verification aid: resend the same attest request once and print only the refusal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("--url is the address to call")
	}
	dev, err := openFor(*state, e)
	if err != nil {
		return err
	}
	m, err := tpm.LoadWith(dev, *state)
	if err != nil {
		return err
	}
	defer m.Close()
	ev, err := tpm.Evidence(m)
	if err != nil {
		return err
	}
	cfg := agent.Configuration{Version: *version, Digest: *digest}
	if *observe {
		cfg = agent.ObserveConfiguration()
	}
	opts := []agent.Option{agent.WithInstanceKey(m.Key())}
	if *replay {
		opts = append(opts, agent.WithHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: &replayTransport{out: e.stdout}}))
	}
	a, err := agent.NewInstance(*issuer, *agentID, ev, cfg, opts...)
	if err != nil {
		return err
	}
	rt, err := a.DPoPTransport(nil, u.Scheme+"://"+u.Host)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *target, nil)
	if err != nil {
		return errors.New("--url is the address to call")
	}
	resp, err := (&http.Client{Transport: rt, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("the call failed: %w", errors.Unwrap(err))
	}
	_ = resp.Body.Close()
	fmt.Fprintln(e.stdout, resp.Status)
	tok, err := a.Token(ctx)
	if err != nil {
		return err
	}
	jkt, custody := claimsOf(tok.Reveal())
	fmt.Fprintf(e.stdout, "cnf.jkt: %s\ncustody: %s\n", jkt, custody)
	if jkt != m.Fingerprints().Key {
		fmt.Fprintln(e.stdout, "warning: the token is not bound to this machine's key")
	}
	return nil
}

// openFor opens the TPM only when the saved machine needs one.
func openFor(state string, e env) (tpm.Device, error) {
	m, err := tpm.Inspect(state, nil)
	if err != nil {
		return nil, err
	}
	if m.Software() {
		return nil, nil
	}
	return e.open()
}

// claimsOf reads the two non-secret claims worth showing from an access token that is a JWT.
func claimsOf(token string) (jkt, custody string) {
	jkt, custody = "not stated", "not stated"
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return
	}
	var c struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
		Custody  string `json:"custody"`
		Instance struct {
			Custody string `json:"custody"`
		} `json:"authfi_instance"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return
	}
	if c.Cnf.JKT != "" {
		jkt = c.Cnf.JKT
	}
	if c.Custody != "" {
		custody = c.Custody
	} else if c.Instance.Custody != "" {
		custody = c.Instance.Custody
	}
	return
}
