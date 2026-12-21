package fake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// AgentID is the agent the fake's attest and token doors serve.
const AgentID = "agt_fake"

// Resource is the path of a DPoP-protected resource on the fake.
const Resource = "/resource"

// Attest is the observable outcome of the fake agent doors.
type Attest struct {
	// Custody is what the minted token states.
	Custody string
	// InstanceKeyJKT is the thumbprint of the key the attestation was bound to.
	InstanceKeyJKT string
	// Tokens are the access tokens issued.
	Tokens []string
}

// AgentDoors makes the platform also serve the agent attest, token and resource doors for the
// machine whose key thumbprint is machineJKT: its custody is the machine's only when the instance
// key is the machine key.
func (p *Platform) AgentDoors(machineJKT string) *Attest {
	a := &Attest{}
	p.agent = &agentDoors{machineJKT: machineJKT, out: a, nonces: map[string]bool{}, attestations: map[string]map[string]string{}}
	return a
}

type agentDoors struct {
	machineJKT   string
	out          *Attest
	nonces       map[string]bool
	attestations map[string]map[string]string
}

func (p *Platform) serveAgent(w http.ResponseWriter, r *http.Request) bool {
	d := p.agent
	if d == nil {
		return false
	}
	switch r.URL.Path {
	case "/.well-known/oauth-authorization-server":
		p.reply(w, 200, map[string]string{"issuer": p.URL(), "token_endpoint": p.URL() + "/oauth/token"})
	case "/.well-known/agent-configuration":
		http.NotFound(w, r)
	case "/apis/regional/v1/ai/agents/attest/challenge":
		n := make([]byte, 12)
		_, _ = rand.Read(n)
		nonce := hex.EncodeToString(n)
		d.nonces[nonce] = true
		p.reply(w, 200, map[string]string{"nonce": nonce})
	case "/apis/regional/v1/ai/agents/attest":
		p.attest(w, r)
	case "/oauth/token":
		p.token(w, r)
	case Resource:
		p.resource(w, r)
	default:
		return false
	}
	return true
}

func (p *Platform) attest(w http.ResponseWriter, r *http.Request) {
	d := p.agent
	var req struct {
		AgentID  string `json:"agent_id"`
		Evidence struct{ Kind, Token string }
		Key      map[string]string `json:"instance_key"`
		Proof    string            `json:"proof"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.AgentID != AgentID {
		p.refuse(w, 401, "EAGT001", "refused", "")
		return
	}
	_, claims := jwtParts(req.Proof)
	nonce, _ := claims["nonce"].(string)
	if !d.nonces[nonce] {
		p.refuse(w, 401, "EAGT002", "proof_replayed", "")
		return
	}
	d.nonces[nonce] = false
	instJKT := jkt(req.Key)
	// the device signature is by the machine key over the attest message
	machine := p.machineByJKT(d.machineJKT)
	msg := []byte("authfi-agent-attest\n" + nonce + "\n" + AgentID + "\n" + instJKT)
	if machine == nil || machine.State != "approved" || !verifyES256(p.keys[d.machineJKT], msg, req.Evidence.Token) {
		p.refuse(w, 401, "EMACH030", "machine_not_approved", "")
		return
	}
	custody := "software"
	if instJKT == d.machineJKT {
		custody = machine.Custody
	}
	now := time.Now().Unix()
	cl := map[string]any{"sub": AgentID, "iat": now, "exp": now + 600, "cnf": map[string]any{"jwk": req.Key},
		"authfi_instance": map[string]any{"instance_id": "inst_" + strings.Repeat("a", 32), "custody": custody}}
	d.attestations[instJKT] = map[string]string{"custody": custody}
	p.reply(w, 200, map[string]any{"attestation": compact(map[string]any{"typ": "oauth-client-attestation+jwt", "alg": "none"}, cl), "expires_in": 600})
}

func (p *Platform) token(w http.ResponseWriter, r *http.Request) {
	d := p.agent
	_ = r.ParseForm()
	_, att := jwtParts(r.Header.Get("OAuth-Client-Attestation"))
	cnf, _ := att["cnf"].(map[string]any)
	jwkAny, _ := cnf["jwk"].(map[string]any)
	jwk := map[string]string{}
	for k, v := range jwkAny {
		jwk[k], _ = v.(string)
	}
	dp := r.Header.Get("DPoP")
	dh, dc := jwtParts(dp)
	hj, _ := dh["jwk"].(map[string]any)
	hjwk := map[string]string{}
	for k, v := range hj {
		hjwk[k], _ = v.(string)
	}
	parts := strings.Split(dp, ".")
	if len(parts) != 3 || jkt(hjwk) != jkt(jwk) || !verifyES256(hjwk, []byte(parts[0]+"."+parts[1]), parts[2]) || dc["htm"] != "POST" {
		p.refuse(w, 400, "EAGT003", "invalid_dpop_proof", "")
		return
	}
	custody := d.attestations[jkt(jwk)]["custody"]
	at := compact(map[string]any{"typ": "at+jwt", "alg": "none"},
		map[string]any{"sub": AgentID, "cnf": map[string]any{"jkt": jkt(jwk)}, "custody": custody, "exp": time.Now().Unix() + 600})
	d.out.Custody, d.out.InstanceKeyJKT = custody, jkt(jwk)
	d.out.Tokens = append(d.out.Tokens, at)
	p.reply(w, 200, map[string]any{"access_token": at, "token_type": "DPoP", "expires_in": 600})
}

func (p *Platform) resource(w http.ResponseWriter, r *http.Request) {
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
	_, claims := jwtParts(auth)
	cnf, _ := claims["cnf"].(map[string]any)
	dh, dc := jwtParts(r.Header.Get("DPoP"))
	hj, _ := dh["jwk"].(map[string]any)
	hjwk := map[string]string{}
	for k, v := range hj {
		hjwk[k], _ = v.(string)
	}
	parts := strings.Split(r.Header.Get("DPoP"), ".")
	sum := sha256.Sum256([]byte(auth))
	if cnf["jkt"] != jkt(hjwk) || len(parts) != 3 || !verifyES256(hjwk, []byte(parts[0]+"."+parts[1]), parts[2]) ||
		dc["ath"] != b64u.EncodeToString(sum[:]) {
		p.refuse(w, 401, "ERES001", "invalid_dpop_proof", "")
		return
	}
	p.reply(w, 200, map[string]bool{"ok": true})
}

func compact(h, c map[string]any) string {
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	return b64u.EncodeToString(hb) + "." + b64u.EncodeToString(cb) + "." + b64u.EncodeToString([]byte("sig"))
}

func jwtParts(tok string) (header, claims map[string]any) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, nil
	}
	for i, dst := range []*map[string]any{&header, &claims} {
		b, _ := b64u.DecodeString(parts[i])
		_ = json.Unmarshal(b, dst)
	}
	return header, claims
}

func (p *Platform) machineByJKT(j string) *Machine {
	for _, m := range p.machines {
		if m.KeyJKT == j {
			return m
		}
	}
	return nil
}
