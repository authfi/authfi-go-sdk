# AuthFI Go SDK

Official Go SDK for [AuthFI](https://authfi.io) — the identity control plane.

## Install

```bash
go get github.com/authfi/authfi-go-sdk@v0.3.0
```

## Quick Start

```go
package main

import (
    "net/http"
    authfi "github.com/authfi/authfi-go-sdk"
)

func main() {
    auth := authfi.New(authfi.Config{
        Issuer:   "https://acme.authfi.io",     // your project's issuer
        Audience: []string{"my-api-client-id"}, // required: the client id of this API
        TenantID: "your-tenant-id",             // recommended: pin the tenant
    })
    if err := auth.Start(); err != nil { // pre-fetches the issuer's key set, and checks the config
        panic(err)
    }

    // chi / gorilla / net/http: permission middleware
    http.Handle("/api/users", auth.Require("read:users")(usersHandler))

    // Role middleware
    http.Handle("/admin", auth.RequireRole("admin")(adminHandler))

    http.ListenAndServe(":8080", nil)
}

func usersHandler(w http.ResponseWriter, r *http.Request) {
    user := authfi.GetUser(r.Context())
    // user.Subject, user.Email, user.Roles, user.Permissions
}
```

## What is verified

`VerifyToken` (and the middleware) accept an access token only when all of these hold:

- it is signed by a key in the issuer's key set, with an algorithm your API names in `Config.Algorithms` (default RS256, PS256, ES256 and EdDSA; ML-DSA-44 and ML-DSA-44-Ed25519 on request), which is the one that key is for (person, agent, CIBA and delegated tokens all verify). See [Post-quantum signatures](#post-quantum-signatures-ml-dsa-44-and-composite);
- `typ` is `at+jwt`, so an ID token is refused as an access token;
- `iss` is the configured issuer and `aud` includes one of the configured audiences. The audience is required, and AuthFI's own audiences (the issuer, anything under it, `authfi-console`, `authfi-workspace`) are refused: mint the token for your API with `resource=<your API's client id>`;
- `exp` is present and in the future, with 60 seconds of leeway (`Config.Leeway`), and `nbf` and `iat` hold;
- `sub` and `tenant_id` are present, and `tenant_id` equals `TenantID` when you set it;
- a token bound to a key (`cnf`, `authfi_mandate`) comes with a DPoP proof for that key, and an agent token also passes the checks in [Agent tokens](#agent-tokens); a delegation chain (an `act` inside an `act`) is refused.
- with `Config.Revocations` set, neither its subject nor its actor was revoked after it was issued (see Revocation).

A refusal is an `*authfi.Error`; read `Code` with `errors.As`. Nothing from the token is in the message.

## Post-quantum signatures: ML-DSA-44 and composite

An application can sign its tokens with pure ML-DSA-44 (FIPS 204) or with the composite ML-DSA-44 + Ed25519, instead
of ES256. The SDK verifies both once you name the algorithm of your API:

```go
client := authfi.New(authfi.Config{
    Issuer: "https://acme.authfi.io", Audience: []string{"my-api-client-id"},
    Algorithms: []string{"ML-DSA-44-Ed25519"}, // add "ES256" while tokens still arrive in both
})
```

- Your API names its algorithms; the token never chooses. Naming a PQ algorithm pins the verifier to the ones named: an
  ES256 or RS256 token is refused (`token_alg_not_allowed`) unless you name that algorithm too.

- The keys are read from the issuer's PQ key set, `<issuer>/.well-known/jwks-pq.json`, by `kid`. It is fetched on the
  first such token, with the same cache and rate limit as the main key set. A PQ key is never read from the main key
  set, and a classical key is never used for a PQ token.
- `alg` is `ML-DSA-44` or `ML-DSA-44-Ed25519`. A composite signature is the ML-DSA-44 signature then the Ed25519
  signature, and **both** must verify: either half alone is refused.
- If the PQ key set cannot be fetched, the token is refused with `jwks_unavailable`; nothing falls back to another
  key or algorithm.
- Verification uses the standard library's `crypto/mldsa`, so naming a PQ algorithm needs **Go 1.27 or later**; with an
  earlier Go, `New` reports it as a configuration error (`sdk_not_configured`) and every verification fails closed.
  RS256, PS256, ES256 and EdDSA work on every Go version.

### ML-DSA-87 agent tokens

An agent token can also be signed with the project's ML-DSA-87 key. Verifying it is opt-in:

```go
client := authfi.New(authfi.Config{
    Issuer: "https://acme.authfi.io", Audience: []string{"my-api-client-id"},
    AcceptMLDSA87AgentTokens: true, // adds ML-DSA-87 to what Algorithms names; default false
})
```

- With the option off (the default) nothing changes: ML-DSA-87 is on no allow-list and its keys are not read from the
  PQ key set.
- With it on, `alg` `ML-DSA-87` is accepted in addition to the algorithms you name. The key set entry (AKP, `alg`
  `ML-DSA-87`, public key 2,592 bytes) says the algorithm and the token header must equal it; the signature is pure
  ML-DSA-87 (4,627 bytes) over the JWS signing input with the empty context. An ML-DSA-87 key never verifies an
  ML-DSA-44 or composite token, and the reverse; a wrong-length key or signature, a missing or unknown `kid`, and a
  classical key under the same `kid` are refused with the codes above.
- Like the other PQ algorithms it needs **Go 1.27 or later**: with an earlier Go, `New` reports the option as a
  configuration error (`sdk_not_configured`).

## Agent tokens

An agent token has an `agt_` subject or `client_id`, or an `act` claim. For these the SDK checks, by default, what a bearer check cannot:

1. **Proof of possession (RFC 9449).** The token carries `cnf.jkt` and arrives as `Authorization: DPoP <token>` with exactly one `DPoP` header: a `dpop+jwt` proof signed with EdDSA, ES256 or PS256 by the key whose thumbprint is `cnf.jkt`, naming this request's method and URL (`htm`, `htu`), issued within the last 60 seconds (5 s of clock skew ahead), carrying the hash of this token (`ath`), and never seen before for that key (`jti`).
2. **Custody of the signing key.** The key set's `x5c` chain certifies the key that signed the token, `x5t#S256` in the token header and the key set equals that certificate, the chain ends at a root pinned by the SHA-256 of its public key (AuthFI Root CA R1 by default), the certificate states AuthFI policy `1.3.6.1.4.1.67322.1.1` or `.1.2`, every CA between states one of them, and the leaf is a signing certificate, not a CA.

A person's bearer token is verified exactly as before. Use `VerifyRequest(r)` or the middleware (`Require`, `RequireRole`, `Authenticate`): they read both schemes. `Verify(ctx, token)` has no request to hold a proof against and refuses an agent token with `agent_token_needs_request`.

| `Config` field | Meaning |
|---|---|
| `AgentTokens` | `AgentEnforce` (the zero value) refuses an agent token that fails a check; `AgentWatch` accepts it and logs the refusal code once per key and reason a minute; `AgentOff` skips the agent checks and has to be set explicitly. A token bound to a key always needs its proof. |
| `PublicURL` | The URL clients call, for example `https://api.acme.com` (a path prefix is allowed). The proof's `htu` must match it plus the request path. Without it the request's own `Host` and TLS state are used. |
| `TrustForwarded` | Read `X-Forwarded-Host` and `X-Forwarded-Proto` for the URL. Off by default; set it only behind a proxy that overwrites both. |
| `ReplayGuard` | Where seen proofs are kept (`Claim(ctx, id, until) (fresh bool, err error)`). The default is bounded and lives in the process, so it is right for one replica: with several replicas give them one shared store. |
| `NonceKey` | 32 or more bytes shared by every replica. Turns on server nonces: a proof without a current one is refused with `dpop_nonce`, the middleware answers with a `DPoP-Nonce` header and `WWW-Authenticate: DPoP error="use_dpop_nonce"`. |
| `RootPins` | Hex SHA-256 of the root public keys a chain may end at, replacing the default (`authfi.DefaultRootPin`). For a private region. |

The resource server:

```go
auth := authfi.New(authfi.Config{
    Issuer:    "https://acme.authfi.io",
    Audience:  []string{"orders-api-client-id"},
    PublicURL: "https://api.acme.com",
})
http.Handle("/orders", auth.Require("read:orders")(ordersHandler))
```

An agent built with the `agent` package calls it. `WithDPoP` binds the agent's token to a key made for this, and `DPoPTransport` sends `Authorization: DPoP` and a fresh proof with every request (a server nonce the API asks for is echoed once):

```go
dpopKey, _ := agent.GenerateKey(agent.ES256, "")
a, _ := agent.New("https://acme.authfi.io", "agt_...", key,
    agent.WithResource("orders-api-client-id"), agent.WithDPoP(dpopKey))
rt, _ := a.DPoPTransport(nil, "https://api.acme.com")
resp, err := (&http.Client{Transport: rt}).Get("https://api.acme.com/orders")
```

The refusal codes are `dpop_missing`, `dpop_multiple`, `dpop_malformed`, `dpop_type`, `dpop_alg`, `dpop_signature`, `dpop_method`, `dpop_url`, `dpop_iat`, `dpop_ath`, `dpop_replayed`, `dpop_key_mismatch`, `dpop_nonce`, `dpop_replay_unavailable`, `chain_not_proven`, `chain_policy`, `chain_pin` and `agent_token_needs_request`. None carries anything from the token or the proof.

## Secrets

A `Config` prints the issuer and the client id and nothing else (under every `fmt` verb, in JSON and in `slog`), and `New` moves `ClientSecret` and `APIKey` into the `Client` as `authfi.Secret` values, so printing a `Client` by any route shows none of them. `fmt` cannot call a `String` method on an unexported field of your own struct, so a `Config` that you embed that way prints its plain fields: keep secrets in the environment or in an `authfi.Secret` (`authfi.NewSecret`, read with `Reveal`).

Errors that carry a server's reply have every secret and every JWT-shaped string removed (`authfi.Scrub`) and are bounded in length. Calls to the management and cloud routes do not follow redirects, so a credential cannot be sent on to another host.

## Features

- Key-set caching: one fetch for a burst of requests, one refetch per 15 seconds for an unknown key id, cached keys kept for an hour if the issuer is unreachable
- `Require("read:users")` middleware: permission checks
- `RequireRole("admin")` middleware: role-based access
- `Authenticate` middleware: token only, no permission check
- `Receiver`: Shared Signals push receiver and `RevocationStore`, so a revoked agent is refused at once (see Revocation)
- Cloud credentials (GCP/AWS/Azure/OCI)
- Verification uses the standard library only; the `agent` package adds `golang.org/x/oauth2` and the OpenTelemetry trace API

## Agents

`github.com/authfi/authfi-go-sdk/agent` is the agent side: an agent signs a short assertion with its own key (Ed25519 by default, ES256 and PS256 too), gets its own token, and acts for a person through CIBA or token exchange.

```go
key, _ := agent.LoadKey("/run/secrets/agent.key", "") // refuses a file others can read
dpopKey, _ := agent.GenerateKey(agent.ES256, "") // the key the tokens are bound to
a, _ := agent.New("https://acme.authfi.io", "agt_...", key,
    agent.WithResource("my-api-client-id"), agent.WithDPoP(dpopKey))

tok, err := a.Token(ctx) // cached, renewed a minute before expiry, a fresh assertion per mint

// For a person, with their approval on their own device:
req, _ := a.RequestUserApproval(ctx, "jane@acme.com", "Refund order 4411", []string{"orders.refund"}, 2*time.Minute)
delegated, err := a.AwaitUserToken(ctx, req) // honours slow_down; a denial returns at once

// Or from a token your user already holds:
delegated, err := a.Exchange(ctx, authfi.NewSecret(userToken), nil, "my-api-client-id")

// Any http.Client can use the current token, sent only to the origins you name, with a proof of
// the key for each request.
rt, _ := a.DPoPTransport(nil, "https://api.example.com")
client := &http.Client{Transport: rt}
```

The key, every token, every assertion and the CIBA handle print redacted and never appear in an error. `agent.ReadResult` reads the gateway's answer to a tool call as a result, a refusal or a hold, and `agent.WithApproval` sends a held call again once a person has decided.

A refusal is a `*agent.TokenError` with the OAuth `Code` (`invalid_client`, `access_denied`, `expired_token`, ...) and is not retried. A network failure while minting is retried twice with a fresh assertion; a request that creates state (CIBA, exchange) is never sent twice. `LoadKey` checks file modes on Linux and macOS only.

## Agents with no key file: sign in as an instance

An agent bound to a workload holds no secret. Each run (an *instance*) makes a key in memory, shows the platform where it runs, and trades that for a 15-minute attestation and a token bound to its key. The key is made on the first sign-in, never when the agent is built.

```go
// Kubernetes: a projected service-account token (audience = your project's origin, expirationSeconds: 600)
ev := agent.KubernetesEvidence("") // default /var/run/secrets/kubernetes.io/serviceaccount/token
// Device: the key the device was bound with; it signs the nonce, the agent and the instance key, and is never sent
// ev, _ := agent.DeviceEvidence(deviceKey)

a, err := agent.NewInstance("https://acme.authfi.io", "agt_...", ev,
	agent.Configuration{Version: 3, Digest: "sha256:..."}) // the approved configuration this run executes

rt, _ := a.DPoPTransport(nil, "https://api.example.com") // Authorization: DPoP and a proof of the instance key per request
```

Or let the environment say it all: `agent.NewInstanceFromEnv()` reads `AUTHFI_ISSUER`, `AUTHFI_AGENT_ID`, `AUTHFI_DEVICE_KEY_FILE` (else the Kubernetes token file; the device key wins when both are there), `AUTHFI_CONFIG_VERSION` and `AUTHFI_CONFIG_DIGEST`, and optionally `AUTHFI_IMAGE_DIGEST`, `AUTHFI_API_ORIGIN` and `AUTHFI_AGENT_RESOURCE`. A new agent a person is observing signs in with `agent.ObserveConfiguration()` (`AUTHFI_CONFIG_OBSERVE=1`); that is never the default. Options passed to `NewInstanceFromEnv` are applied after the environment, so an option overrides the variable that names the same setting.

The attestation and the token are cached, shared by concurrent callers, and renewed lazily on the call path a minute before they end: a warm call makes no request. A sign-in request is never sent twice, because its evidence works once; the platform answers every failed sign-in the same way, so the error says what to check and the reason is on the audit tape (`agent.attest.refused`). A Kubernetes token counts as used once the sign-in has sent it, so a connection that fails after the send leaves the next sign-in waiting until the kubelet rotates the file (up to about 8 minutes); a token that lives longer than 600 seconds is named before it is sent. If a renewal cannot reach the platform (no connection or a 5xx) while the current token is still valid, that token is used until it expires and a warning is logged; a refusal such as `invalid_client` is never softened. Acting for a person (CIBA, token exchange) is not yet available to an instance and returns code `not_supported`.

## Call tools and models through the gateway

The gateway's two doors are `<issuer>/gateway/mcp` for tools and `<issuer>/gateway/llm` for models. `a.Gateway()` holds a token for each and sends every request only the token of its door.

```go
a, err := agent.NewInstanceFromEnv()
gw := a.Gateway()
client, err := gw.Client() // the token, a proof of its key and X-Request-Id on every request

// Tools: the MCP Go SDK (github.com/modelcontextprotocol/go-sdk/mcp)
session, err := mcp.NewClient(&mcp.Implementation{Name: "my-agent", Version: "1"}, nil).Connect(ctx,
    &mcp.StreamableClientTransport{Endpoint: gw.MCPURL(), HTTPClient: client}, nil)
res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "tickets__reply", Arguments: map[string]any{"ticket": "4821"}})

// Models: give a provider's SDK gw.ModelBaseURL("openai") or gw.ModelBaseURL("anthropic") and client
```

### A task for one job

A mandate (a task in the console) is a person's authority for one piece of work, bounded by a task template of the project's. The agent asks for it with that person's access token and does the work through the mandate's gateway.

```go
// a is an agent signed in as an instance
m, err := a.RequestMandate(ctx, "support.refund", authfi.NewSecret(personToken), map[string]any{"order": "4411"})
if err != nil {
    return err
}
if m.Pending() {
    fmt.Println("waiting for approval", m.ApprovalURL)
    if m, err = a.AwaitMandate(ctx, m); err != nil {
        return err // refused, or it ran out
    }
}
client, err := m.Gateway().Client() // every call is held to the mandate
```

A request the gateway refuses with HTTP 401 or 403 fails with a `*agent.GatewayError` that carries the reason. A refused tool call is a result: read it with `agent.ReadResult`.

## Revocation: stop an agent's tokens the moment AuthFI withdraws it

Access tokens verify offline, so a revoked or suspended agent keeps working until its token expires, unless AuthFI tells you. AuthFI sends a signed Shared Signals event (RFC 8935 push) when an agent is revoked, suspended or deleted. A `Receiver` takes it and your `Client` refuses the agent's earlier tokens at once.

```go
store := authfi.NewRevocationStore(authfi.RevocationOptions{
    TokenLifetime: 24 * time.Hour, // at least the longest token you accept
})
auth := authfi.New(authfi.Config{
    Issuer:      "https://acme.authfi.io",
    Audience:    []string{"my-api-client-id"},
    Revocations: store, // Verify and the middleware now check revocations
})
recv, err := auth.NewReceiver(authfi.ReceiverConfig{
    Audience:  "my-stream",                        // the audience you registered the stream with
    AuthToken: authfi.NewSecret(pushBearer),       // optional: the bearer AuthFI sends on each push
    OnSignal:  func(s authfi.Signal) { log.Printf("%s %s", s.Event, s.Subject) },
})
http.Handle("/ssf/push", recv) // the https URL you register as the stream endpoint
```

What the receiver does, in order, and what it refuses:

- POST with `Content-Type: application/secevent+jwt`, at most 16 KiB; any other method is 405. If you set `AuthToken`, the push must carry that bearer (401 otherwise).
- The SET is a JWS signed by a key in the project's key set (the one that verifies agent tokens), with `typ` `secevent+jwt`. `none` and HMAC are refused. AuthFI treats a 400 as final and stops the stream, so a condition that can heal answers 503 and AuthFI retries: a key that is not in the key set yet (a rotation), a key set that cannot be read, or an `iat` more than 60 seconds ahead of this server's clock.
- `iss` is the configured issuer, `aud` includes your stream audience, `jti` and `iat` are present, `iat` is present, `exp` (if present) has not passed, `sub_id` names the subject, `events` holds objects.
- Accepted: `202`. Refused: `400` with `{"err": ..., "description": ...}` where `err` is `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience` or `authentication_failed`. Nothing is recorded for a refused SET.
- A SET older than any token it could affect (`TokenLifetime` plus the clock leeway) is answered `202` and not applied.
- A `jti` seen before is answered `202` and applied once, so AuthFI can retry a push whose answer was lost. The set of seen ids is bounded.

`session-revoked`, `account-purged` and `credential-compromise` revoke the subject: tokens issued at or before the SET's `iat` are refused with code `token_revoked`, and a token issued after it is accepted. A delegated token is refused when its actor (`act.sub`) is revoked. With `Revocations` set, a token with no `iat` is refused (`token_iat_required`). `token-claims-change` with `resumed: true` reaches `OnSignal` with `Resumed` set and changes nothing else: a resumed agent mints a new token, which is newer than the revocation.

A refused token's `*authfi.Error` carries the jti of the revoking SET in `Ref` (and in the debug log line), so a refusal can be traced to the event that caused it. `store.Revoke(subject, notBefore)`, `store.RevokeRef(subject, notBefore, ref)` and `store.IsRevoked(subject, issuedAt)` are there for your own use. The store holds at most `MaxEntries` subjects (default 100,000) and forgets a revocation once it is older than `TokenLifetime` plus the clock leeway. `Verify` refuses a token that lives longer than `TokenLifetime` (code `sdk_not_configured`, HTTP 503 from the middleware): raise `TokenLifetime` to your longest token lifetime. When it is full it drops the oldest revocations and refuses every token issued before the newest one it dropped, whatever its subject, until that time passes `TokenLifetime`: a full store costs some holders a new token and never lets a revoked one through.

Subjects match exactly: `agent:agt_42` is not `AGENT:AGT_42` and not a bare `agt_42`. AuthFI always sends the `agent:<id>` form.

To register the stream from code, `auth.RegisterStream(ctx, bearer, authfi.StreamRequest{Audience: "my-stream", EndpointURL: "https://api.example.com/ssf/push", AuthToken: pushBearer})` reads the issuer's `/.well-known/ssf-configuration` and posts the registration to the `configuration_endpoint` it names, which must be on the issuer's host. The bearer is a credential allowed to register streams.

The store lives in memory. A restart empties it, so until the tokens issued before the restart expire, a revoked agent is accepted again; a replica only learns of revocations pushed to its own endpoint. Run one stream per process and keep the token lifetime short.

## Cloud Credentials

```go
creds, err := auth.CloudCredentials(userToken, "gcp", map[string]string{
    "project": "my-project",
})
```

## Running Tests

```bash
go test -v ./...
```

## License

MIT
