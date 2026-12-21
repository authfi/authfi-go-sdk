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
	var f finishReply
	if err := c.post(ctx, "finish", http.StatusCreated, finishRequest{ChallengeID: b.ChallengeID, Secret: secret, Key: &kp}, &f); err != nil {
		return err
	}
	if err := m.record(f, modeTPM, cfg, Fingerprint(ek.Public), Fingerprint(akParams.Public)); err != nil {
		return err
	}
	if err := m.adoptSigner(m.tkey.Signer()); err != nil {
		return err
	}
	return m.saveTPM(f)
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
	if err := c.post(ctx, "finish", http.StatusCreated, finishRequest{ChallengeID: b.ChallengeID, SoftwareProof: proof}, &f); err != nil {
		return err
	}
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
