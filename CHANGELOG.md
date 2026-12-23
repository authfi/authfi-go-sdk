# Changelog

All notable changes to this module. It follows [Semantic Versioning](https://semver.org): before 1.0 a minor
version may break, but only with an entry here. The module is versioned by git tag (`go get
github.com/authfi/authfi-go-sdk@v0.3.0`).

## 0.3.0 - 2026-12-24

### Changed

- `TokenSource()` of an agent whose tokens are bound answers `TokenType` `DPoP`. A client that reads only the token,
  such as `oauth2.Transport`, sends no proof and is refused: use `agent.Transport`. `Transport` sends no bound token whose
  key it cannot get.
- **A refused sign-in is held, not asked again on every call**: after the platform answers 401, 403 or 429, `Token`
  answers the same refusal from memory until the next attempt is due. The wait starts at 5 seconds, doubles up to 15
  minutes and honours `Retry-After`; `WithRefusalBackoff` sets it.

### Added

- A request stopped by the network in front of AuthFi says so, with the reference to quote.
- **`Agent.Gateway()`**: the project's gateway doors (`/gateway/mcp`, `/gateway/llm`), a token for each, `MCPURL`,
  `LLMURL`, `ModelBaseURL`, `Client` and `Transport`, and `*GatewayError` with the reason of a refused request.
- A token answer with no OAuth error is reported with its status, the request id and, for an error page, its first
  line with everything the request sent taken out.
- **Mandates**: `Agent.RequestMandate` and `AwaitMandate` start a task for a person, and `Mandate.Gateway()` makes every
  call inside it.
- **`agent.Transport` proves a bound token**: a token source of an instance, or of an agent built `WithDPoP`, is sent as
  `Authorization: DPoP` with a proof per request. `DPoPTransport` is unchanged.

- **Opt-in verification of ML-DSA-87 agent tokens** (`Config.AcceptMLDSA87AgentTokens`, default false). Off, behaviour
  is unchanged. On, `alg: ML-DSA-87` is accepted with a key of the PQ key set (AKP, 2,592 bytes), the header equal to
  the key's algorithm, a 4,627-byte pure ML-DSA-87 signature and the empty context. Needs Go 1.27. Tested with the
  ML-DSA-87 vectors shared with the kernel (`testdata/pq/*-87.json`).

- **Verification of ML-DSA-44 and composite ML-DSA-44-Ed25519 tokens.** Keys come from the issuer's PQ key set
  (`/.well-known/jwks-pq.json`) by `kid`; a composite token verifies only when both halves do, and never against a
  classical key. `Config.Algorithms` names the algorithms of the API (default classical); the token never chooses, so a classical token cannot downgrade an API pinned to a PQ algorithm. Needs Go 1.27 (`crypto/mldsa`) to name a PQ algorithm.
  Tested with the vectors shared by every AuthFI SDK (`testdata/pq`).

## 0.2.0

The first tagged version. Earlier commits were consumed by pseudo-version.

### Added

- **Strict access-token verification** for RS256, PS256, ES256 and EdDSA tokens: `typ` must be `at+jwt`, and `iss`,
  a required audience that is never AuthFI's own, `exp`, `sub` and the tenant are checked. ID tokens are refused.
  The issuer's key set is cached with a rate limit and a single in-flight fetch.
- **The `agent` package** for AI agents: the agent's own key (EdDSA, ES256 or PS256) and token with a fresh
  assertion per mint, CIBA, RFC 8693 token exchange, approval status, a `Transport` that sends the token only to
  the origins you name and never follows a redirect with a credential, and a reader for the gateway's answers.
- **Verification of agent tokens**: DPoP proofs (RFC 9449) and the AuthFI certificate chain of the signing key are
  verified by default. The proof replay guard is bounded per proof key, and a full guard answers
  `dpop_replay_guard_full`.
- **Revocation**: a Shared Signals push receiver (RFC 8935) and a bounded revocation store wired into `Verify`, so
  a token of an agent that AuthFI has withdrawn is refused at once instead of when it expires.
- **`agent.Spotlight`** marks a tool result as data, with its source and a fresh random id the content cannot
  forge, so a model can tell a tool's data from an instruction.

### Changed

- Every secret in `Config`, `Client`, errors and logs is redacted.
- Go 1.21 or later is required.
