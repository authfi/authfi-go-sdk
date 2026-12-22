package tpm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"
)

// EnrolConfig describes one enrolment.
type EnrolConfig struct {
	// Issuer is the project's own address, for example https://acme.authfi.io.
	Issuer string
	// Token is the enrolment token a person made in the console. It works once.
	Token string
	// StatePath is where the machine's blobs are kept. Default: DefaultStatePath.
	StatePath string
	// HTTPClient makes the requests. Default: a client with a 30 s timeout.
	HTTPClient *http.Client
	// Hostname is shown to the approver. Default: the host's name.
	Hostname string
	// Software enrols a host that has no TPM. The machine is labelled software and the platform
	// shows it so; a project that requires hardware refuses it.
	Software bool
	// Device is the TPM to use. Default: Open.
	Device Device
	// OnPending is called with the fingerprints once the platform has the request, so they can be
	// shown to the person who approves it.
	OnPending func(Fingerprints)
	// ReplayFinish, when set, resends the same finish request once after it succeeded and passes
	// the platform's answer (a refusal code and reason, or "accepted") to it. A verification aid:
	// nothing is kept.
	ReplayFinish func(result string)
	// EKChain are intermediate certificates (DER) between the EK certificate and its root, sent
	// with the enrolment. For a network with no outbound access.
	EKChain [][]byte
	// EKChainFile is a PEM file of such intermediates, or one DER certificate.
	EKChainFile string
	// NoChainFetch stops the client from fetching the EK certificate's issuers from their CA Issuers
	// addresses. Otherwise it fetches up to four, http or https only, 5 s and 64 KiB each.
	NoChainFetch bool
	// AllowPrivateAIA lets the EK certificate's issuers be fetched from private addresses (RFC 1918,
	// unique local), where a customer's internal PKI serves them. Loopback, link-local, unspecified
	// and multicast addresses are never fetched.
	AllowPrivateAIA bool
	// ChainFetchTotal is the time for the whole chain fetch. Default: 20 s.
	ChainFetchTotal time.Duration
	// ChainFetchTimeout is the time for each fetch. Default: 5 s.
	ChainFetchTimeout time.Duration
	// OnWarning receives notes about what could not be done, never a secret or a query string.
	OnWarning func(string)
	// NoWait returns as soon as the request is pending instead of waiting for the decision.
	NoWait bool
	// PollInterval is how often the decision is asked for. Default: 5 s.
	PollInterval time.Duration
}

// Enrol enrols this machine: it proves to the platform that its key was made in this TPM, then
// waits for a person to approve it. The blobs are saved under StatePath, readable by the owner
// only, and are useless on any other TPM.
func Enrol(ctx context.Context, cfg EnrolConfig) (*Machine, error) {
	if cfg.Token == "" {
		return nil, errors.New("tpm: the enrolment token is required")
	}
	c, err := newClient(cfg.Issuer, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	if cfg.StatePath == "" {
		cfg.StatePath = DefaultStatePath()
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	if hasState(cfg.StatePath) {
		return nil, ErrAlreadyEnrolled
	}
	if err := prepareDir(cfg.StatePath); err != nil {
		return nil, err
	}
	m := &Machine{dir: cfg.StatePath, http: cfg.HTTPClient}
	if cfg.Software {
		err = m.enrolSoftware(ctx, c, cfg)
	} else {
		err = m.enrolTPM(ctx, c, cfg)
	}
	if err != nil {
		_ = m.Close()
		cleanState(cfg.StatePath)
		return nil, err
	}
	if cfg.OnPending != nil {
		cfg.OnPending(m.Fingerprints())
	}
	if cfg.NoWait {
		return m, nil
	}
	if err := m.Wait(ctx, cfg.PollInterval); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

func (m *Machine) enrolTPM(ctx context.Context, c *client, cfg EnrolConfig) error {
	dev := cfg.Device
	if dev == nil {
		var err error
		if dev, err = Open(); err != nil {
			return fmt.Errorf("%w (a host with no TPM can enrol as a software machine)", err)
		}
	}
	m.dev = dev
	ek, err := dev.EK()
	if err != nil {
		return err
	}
	if ek.Chain, err = ekChain(ctx, ek, cfg); err != nil {
		return err
	}
	if m.ak, err = dev.NewAK(); err != nil {
		return err
	}
	akParams := m.ak.Params()
	var b beginReply
	req := beginRequest{Token: cfg.Token, Hostname: cfg.Hostname, OS: runtime.GOOS,
		TPM: &beginTPM{EKPublic: ek.Public, EKCert: ek.Cert, EKChain: ek.Chain, AK: toWire(akParams)}}
	if err := c.post(ctx, "begin", http.StatusOK, req, &b); err != nil {
		return err
	}
	if b.ChallengeID == "" || b.Nonce == "" || len(b.Credential) == 0 || len(b.EncryptedSecret) == 0 {
		return errors.New("tpm: the platform's challenge is incomplete")
	}
	secret, err := m.ak.ActivateCredential(b.Credential, b.EncryptedSecret)
	if err != nil {
		return err
	}
	if m.tkey, err = dev.NewKey(m.ak, Qualifying(b.ChallengeID, b.Nonce)); err != nil {
		return err
	}
	kp := toWire(m.tkey.Params())
	fin := finishRequest{ChallengeID: b.ChallengeID, Secret: secret, Key: &kp}
	if b.QuoteRequired {
		if fin.Quote, err = m.quote(b); err != nil {
			return err
		}
	}
	var f finishReply
	if err := c.post(ctx, "finish", http.StatusCreated, fin, &f); err != nil {
		return err
	}
	replayFinish(ctx, c, cfg, fin)
	if err := m.record(f, modeTPM, cfg, Fingerprint(ek.Public), Fingerprint(akParams.Public)); err != nil {
		return err
	}
	if err := m.adoptSigner(m.tkey.Signer()); err != nil {
		return err
	}
	return m.saveTPM(f)
}

// quote has the AK quote the PCRs the platform named, over the challenge nonce as sent.
func (m *Machine) quote(b beginReply) (*wireQuote, error) {
	if len(b.PCRIndices) == 0 || len(b.PCRIndices) > 24 {
		return nil, errors.New("tpm: the platform asked for a quote of no PCRs or too many")
	}
	for _, i := range b.PCRIndices {
		if i < 0 || i > 23 {
			return nil, errors.New("tpm: the platform asked for a PCR that does not exist")
		}
	}
	q, err := m.ak.Quote([]byte(b.Nonce), b.PCRIndices)
	if err != nil {
		return nil, err
	}
	out := &wireQuote{Quote: q.Quote, Signature: q.Signature}
	for _, p := range q.PCRs {
		out.PCRs = append(out.PCRs, wirePCR{Index: p.Index, Alg: p.Alg, Digest: p.Digest})
	}
	return out, nil
}

func (m *Machine) saveTPM(f finishReply) error {
	akBlob, err := m.ak.Marshal()
	if err != nil {
		return err
	}
	keyBlob, err := m.tkey.Marshal()
	if err != nil {
		return err
	}
	return m.persist(f, map[string][]byte{akBlobName: akBlob, keyBlobName: keyBlob})
}

func (m *Machine) enrolSoftware(ctx context.Context, c *client, cfg EnrolConfig) error {
	key, pk, err := newSoftwareKey()
	if err != nil {
		return err
	}
	var b beginReply
	req := beginRequest{Token: cfg.Token, Hostname: cfg.Hostname, OS: runtime.GOOS, SoftwareKey: key.PublicJWK()}
	if err := c.post(ctx, "begin", http.StatusOK, req, &b); err != nil {
		return err
	}
	if b.ChallengeID == "" || b.Nonce == "" {
		return errors.New("tpm: the platform's challenge is incomplete")
	}
	proof, err := softwareProof(pk, b.ChallengeID, b.Nonce)
	if err != nil {
		return err
	}
	var f finishReply
	sfin := finishRequest{ChallengeID: b.ChallengeID, SoftwareProof: proof}
	if err := c.post(ctx, "finish", http.StatusCreated, sfin, &f); err != nil {
		return err
	}
	replayFinish(ctx, c, cfg, sfin)
	if err := m.record(f, modeSoftware, cfg, "", ""); err != nil {
		return err
	}
	if err := m.adoptKey(key); err != nil {
		return err
	}
	if err := key.WriteFile(softwareKeyPath(m.dir)); err != nil {
		return err
	}
	return m.persist(f, nil)
}

// record checks the platform's answer against what this host knows, and keeps it.
func (m *Machine) record(f finishReply, mode string, cfg EnrolConfig, ekSHA, akSHA string) error {
	if f.MachineID == "" || f.StatusSecret == "" {
		return errors.New("tpm: the platform's answer names no machine")
	}
	if mode == modeTPM && (f.EKSHA256 != ekSHA || f.AKSHA256 != akSHA) {
		return errors.New("tpm: the platform computed other fingerprints than this host did: the enrolment is not trusted")
	}
	if mode == modeSoftware && f.Custody != "" && f.Custody != "software" {
		return errors.New("tpm: the platform did not label a software machine as software")
	}
	m.st = stateFile{Mode: mode, Issuer: cfg.Issuer, MachineID: f.MachineID, State: f.State, Custody: f.Custody,
		EKTrust: f.EKTrust, EKSHA256: ekSHA, AKSHA256: akSHA, KeyJKT: f.KeyJKT, Hostname: cfg.Hostname}
	if mode == modeSoftware {
		m.st.Custody = "software"
	}
	return nil
}

func (m *Machine) persist(f finishReply, blobs map[string][]byte) error {
	for name, b := range blobs {
		if err := writeFile(m.dir, name, b); err != nil {
			return err
		}
	}
	if err := writeFile(m.dir, statusSecretName, []byte(f.StatusSecret)); err != nil {
		return err
	}
	return saveState(m.dir, m.st)
}

// replayFinish resends a finish request that was accepted and reports how the platform answers.
func replayFinish(ctx context.Context, c *client, cfg EnrolConfig, fin finishRequest) {
	if cfg.ReplayFinish == nil {
		return
	}
	var again finishReply
	err := c.post(ctx, "finish", http.StatusCreated, fin, &again)
	var re *RefusedError
	switch {
	case err == nil:
		cfg.ReplayFinish("accepted")
	case errors.As(err, &re):
		cfg.ReplayFinish(fmt.Sprintf("refused %s %s", re.Code, re.Reason))
	default:
		cfg.ReplayFinish("not answered")
	}
}

// ekChain is the intermediates to send: those the device knows, those given, and those the EK
// certificate's issuer addresses lead to.
func ekChain(ctx context.Context, ek EK, cfg EnrolConfig) ([][]byte, error) {
	chain := append([][]byte(nil), ek.Chain...)
	chain = append(chain, cfg.EKChain...)
	if cfg.EKChainFile != "" {
		certs, err := certsFromFile(cfg.EKChainFile)
		if err != nil {
			return nil, err
		}
		chain = append(chain, certs...)
	}
	if len(ek.Cert) == 0 || cfg.NoChainFetch || len(ek.IssuerURLs) == 0 {
		return chain, nil
	}
	total := cfg.ChainFetchTotal
	if total <= 0 {
		total = defaultChainAll
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	f := chainFetcher{timeout: cfg.ChainFetchTimeout, allowPrivate: cfg.AllowPrivateAIA, warn: cfg.OnWarning}
	return f.collect(ctx, ek.IssuerURLs, chain), nil
}
