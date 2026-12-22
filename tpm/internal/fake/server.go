package fake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/authfi/authfi-go-sdk/tpm"
)

var b64u = base64.RawURLEncoding

// Machine is what the platform recorded.
type Machine struct {
	ID, State, Custody, EKTrust, EKSHA, AKSHA, KeyJKT, Reason string
	statusSecret                                              string
}

type challenge struct {
	nonce    string
	ek, akp  []byte
	software map[string]string
	secret   []byte
	spent    bool
	pcrs     []int
}

// Platform is a fake of the three enrolment doors.
type Platform struct {
	// Server is the HTTP server; its URL is the issuer.
	Server *httptest.Server
	// Tokens are the enrolment tokens it accepts, each once.
	mu         sync.Mutex
	tokens     map[string]bool
	challenges map[string]*challenge
	machines   map[string]*Machine
	// Bodies are the request bodies it received, by step.
	Bodies map[string][][]byte
	// ForceNonce makes begin answer this nonce, as a platform that reuses one would.
	ForceNonce string
	// LeakInErrors puts the request's token into the message of every refusal, to prove the client
	// never repeats a platform's text.
	LeakInErrors bool
	// ForceCustody makes finish answer this custody for every machine.
	ForceCustody string
	// RequirePCRs makes begin ask for a quote of these PCRs, as a project with PCR policy enforce does.
	RequirePCRs []int
	// ForceEKSHA makes finish answer this EK fingerprint instead of the real one.
	ForceEKSHA string
	// StatusState and StatusCustody override what the status door answers.
	StatusState, StatusCustody string
	// EmptyChallenge makes a TPM begin answer carry no credential.
	EmptyChallenge bool

	agent *agentDoors
	keys  map[string]map[string]string
}

// NewPlatform starts a platform that accepts the given enrolment tokens.
func NewPlatform(t testing.TB, tokens ...string) *Platform {
	p := &Platform{tokens: map[string]bool{}, challenges: map[string]*challenge{}, machines: map[string]*Machine{}, Bodies: map[string][][]byte{}, keys: map[string]map[string]string{}}
	for _, tok := range tokens {
		p.tokens[tok] = true
	}
	p.Server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.Server.Close)
	return p
}

// URL is the issuer.
func (p *Platform) URL() string { return p.Server.URL }

// Machines lists what is recorded.
func (p *Platform) Machines() []*Machine {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*Machine
	for _, m := range p.machines {
		out = append(out, m)
	}
	return out
}

// Decide sets a machine's state, as a person's decision does.
func (p *Platform) Decide(id, state, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.machines[id]
	m.State, m.Reason = state, reason
}

func (p *Platform) serve(w http.ResponseWriter, r *http.Request) {
	if p.serveAgentLocked(w, r) {
		return
	}
	step := strings.TrimPrefix(r.URL.Path, "/apis/regional/v1/machines/enrol/")
	var raw json.RawMessage
	if json.NewDecoder(r.Body).Decode(&raw) != nil {
		p.refuse(w, 400, "EMACH001", "bad_request", "")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Bodies[step] = append(p.Bodies[step], raw)
	switch step {
	case "begin":
		p.begin(w, raw)
	case "finish":
		p.finish(w, raw)
	case "status":
		p.status(w, raw)
	default:
		http.NotFound(w, r)
	}
}

func (p *Platform) refuse(w http.ResponseWriter, status int, code, reason, token string) {
	msg := "refused"
	if p.LeakInErrors {
		msg = "refused for token " + token
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "reason": reason, "message": msg})
}

func (p *Platform) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Platform) begin(w http.ResponseWriter, raw []byte) {
	var req struct {
		Token string `json:"token"`
		TPM   *struct {
			EKPublic []byte `json:"ek_public"`
			AK       struct {
				Public []byte `json:"public"`
			} `json:"ak"`
		} `json:"tpm"`
		SoftwareKey map[string]string `json:"software_key"`
	}
	if json.Unmarshal(raw, &req) != nil || (req.TPM == nil) == (req.SoftwareKey == nil) {
		p.refuse(w, 400, "EMACH001", "bad_request", req.Token)
		return
	}
	live, known := p.tokens[req.Token]
	if !known {
		p.refuse(w, 401, "EMACH002", "token_invalid", req.Token)
		return
	}
	if !live {
		p.refuse(w, 401, "EMACH003", "token_used", req.Token)
		return
	}
	p.tokens[req.Token] = false
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	c := &challenge{nonce: b64u.EncodeToString(nonce), software: req.SoftwareKey}
	if p.ForceNonce != "" {
		c.nonce = p.ForceNonce
	}
	cid := hex.EncodeToString(id)
	out := map[string]any{"challenge_id": cid, "nonce": c.nonce, "expires_in": 120}
	if req.TPM != nil {
		pub, err := x509.ParsePKIXPublicKey(req.TPM.EKPublic)
		ekPub, ok := pub.(*rsa.PublicKey)
		if err != nil || !ok {
			p.refuse(w, 400, "EMACH004", "ek_key_mismatch", req.Token)
			return
		}
		c.secret = make([]byte, 32)
		_, _ = rand.Read(c.secret)
		c.ek, c.akp = req.TPM.EKPublic, req.TPM.AK.Public
		cred, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, ekPub, c.secret, sha256Sum(c.akp))
		out["credential"], out["encrypted_secret"] = cred, []byte("wrapped")
		if p.EmptyChallenge {
			delete(out, "credential")
		}
		if len(p.RequirePCRs) > 0 {
			out["quote_required"], out["pcr_indices"] = true, p.RequirePCRs
			c.pcrs = p.RequirePCRs
		}
	}
	p.challenges[cid] = c
	p.reply(w, 200, out)
}

func (p *Platform) finish(w http.ResponseWriter, raw []byte) {
	var req struct {
		ChallengeID   string `json:"challenge_id"`
		Secret        []byte `json:"secret"`
		SoftwareProof string `json:"software_proof"`
		Quote         *struct {
			Quote     []byte `json:"quote"`
			Signature []byte `json:"signature"`
			PCRs      []struct {
				Index  int    `json:"index"`
				Alg    string `json:"alg"`
				Digest []byte `json:"digest"`
			} `json:"pcrs"`
		} `json:"quote"`
		Key *struct {
			Public            []byte `json:"public"`
			CreateAttestation []byte `json:"create_attestation"`
			CreateSignature   []byte `json:"create_signature"`
		} `json:"key"`
	}
	if json.Unmarshal(raw, &req) != nil || p.challenges[req.ChallengeID] == nil {
		p.refuse(w, 404, "EMACH010", "challenge_expired", "")
		return
	}
	c := p.challenges[req.ChallengeID]
	if c.spent {
		p.refuse(w, 409, "EMACH011", "challenge_spent", "")
		return
	}
	c.spent = true
	m := &Machine{ID: "mch_" + req.ChallengeID[:12], State: "pending"}
	var jwk map[string]string
	if c.software != nil {
		jwk = c.software
		if !verifyES256(jwk, tpm.SoftwareMessage(req.ChallengeID, c.nonce), req.SoftwareProof) {
			p.refuse(w, 400, "EMACH012", "proof_invalid", "")
			return
		}
		m.Custody, m.EKTrust = "software", "none"
	} else {
		if req.Key == nil || subtle.ConstantTimeCompare(req.Secret, c.secret) != 1 {
			p.refuse(w, 400, "EMACH013", "activation_wrong_secret", "")
			return
		}
		akPub, err := x509.ParsePKIXPublicKey(c.akp)
		if err != nil {
			p.refuse(w, 400, "EMACH014", "ak_invalid", "")
			return
		}
		want := append(append([]byte("certify\n"), tpm.Qualifying(req.ChallengeID, c.nonce)...), sha256Sum(req.Key.Public)...)
		if string(want) != string(req.Key.CreateAttestation) {
			p.refuse(w, 400, "EMACH015", "certify_stale", "")
			return
		}
		h := sha256.Sum256(req.Key.CreateAttestation)
		if !ecdsa.VerifyASN1(akPub.(*ecdsa.PublicKey), h[:], req.Key.CreateSignature) {
			p.refuse(w, 400, "EMACH016", "certify_invalid", "")
			return
		}
		if c.pcrs != nil {
			if !p.quoteOK(akPub.(*ecdsa.PublicKey), c, req.Quote) {
				p.refuse(w, 400, "EMACH018", "pcr_missing", "")
				return
			}
		} else if req.Quote != nil {
			p.refuse(w, 400, "EMACH019", "bad_request", "")
			return
		}
		pub, err := x509.ParsePKIXPublicKey(req.Key.Public)
		ec, ok := pub.(*ecdsa.PublicKey)
		if err != nil || !ok || ec.Curve != elliptic.P256() {
			p.refuse(w, 400, "EMACH017", "key_not_in_tpm", "")
			return
		}
		jwk = map[string]string{"kty": "EC", "crv": "P-256", "x": b64u.EncodeToString(ec.X.FillBytes(make([]byte, 32))), "y": b64u.EncodeToString(ec.Y.FillBytes(make([]byte, 32)))}
		m.Custody, m.EKTrust = "hardware", "pinned"
		m.EKSHA, m.AKSHA = hex.EncodeToString(sha256Sum(c.ek)), hex.EncodeToString(sha256Sum(c.akp))
	}
	m.KeyJKT = jkt(jwk)
	p.keys[m.KeyJKT] = jwk
	if p.ForceEKSHA != "" {
		m.EKSHA = p.ForceEKSHA
	}
	if p.ForceCustody == "-" {
		m.Custody = ""
	} else if p.ForceCustody != "" {
		m.Custody = p.ForceCustody
	}
	sec := make([]byte, 16)
	_, _ = rand.Read(sec)
	m.statusSecret = b64u.EncodeToString(sec)
	p.machines[m.ID] = m
	p.reply(w, 201, map[string]string{"machine_id": m.ID, "state": "pending", "custody": m.Custody, "ek_trust": m.EKTrust,
		"ek_sha256": m.EKSHA, "ak_sha256": m.AKSHA, "key_jkt": m.KeyJKT, "status_secret": m.statusSecret})
}

func (p *Platform) status(w http.ResponseWriter, raw []byte) {
	var req struct{ MachineID, StatusSecret string }
	var in map[string]string
	_ = json.Unmarshal(raw, &in)
	req.MachineID, req.StatusSecret = in["machine_id"], in["status_secret"]
	m := p.machines[req.MachineID]
	if m == nil || subtle.ConstantTimeCompare([]byte(m.statusSecret), []byte(req.StatusSecret)) != 1 {
		p.refuse(w, 404, "EMACH020", "machine_not_found", "")
		return
	}
	state, custody := m.State, m.Custody
	if p.StatusState != "" {
		state = p.StatusState
	}
	if p.StatusCustody != "" {
		custody = p.StatusCustody
	}
	p.reply(w, 200, map[string]string{"state": state, "custody": custody, "decision_reason": m.Reason})
}

func jkt(jwk map[string]string) string {
	canon := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, jwk["crv"], jwk["x"], jwk["y"])
	s := sha256.Sum256([]byte(canon))
	return b64u.EncodeToString(s[:])
}

// verifyES256 checks a raw r||s signature, as the kernel's ES256 check does.
func verifyES256(jwk map[string]string, msg []byte, sig string) bool {
	raw, err := b64u.DecodeString(sig)
	if err != nil || len(raw) != 64 {
		return false
	}
	x, _ := b64u.DecodeString(jwk["x"])
	y, _ := b64u.DecodeString(jwk["y"])
	pub := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	h := sha256.Sum256(msg)
	return ecdsa.Verify(&pub, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}

// VerifyES256 is verifyES256 for tests of signatures a machine key made.
func VerifyES256(jwk map[string]string, msg, sig []byte) bool {
	return verifyES256(jwk, msg, b64u.EncodeToString(sig))
}

func (p *Platform) serveAgentLocked(w http.ResponseWriter, r *http.Request) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.serveAgent(w, r)
}

// quoteOK checks the AK's signature, the nonce and every named PCR value.
func (p *Platform) quoteOK(ak *ecdsa.PublicKey, c *challenge, q *struct {
	Quote     []byte `json:"quote"`
	Signature []byte `json:"signature"`
	PCRs      []struct {
		Index  int    `json:"index"`
		Alg    string `json:"alg"`
		Digest []byte `json:"digest"`
	} `json:"pcrs"`
}) bool {
	if q == nil || !strings.HasPrefix(string(q.Quote), "quote\n"+c.nonce) || len(q.PCRs) != len(c.pcrs) {
		return false
	}
	h := sha256.Sum256(q.Quote)
	if !ecdsa.VerifyASN1(ak, h[:], q.Signature) {
		return false
	}
	for i, v := range q.PCRs {
		if v.Index != c.pcrs[i] || v.Alg != "sha256" || string(v.Digest) != string(PCRValue(v.Index)) {
			return false
		}
	}
	return true
}
