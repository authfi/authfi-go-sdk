# Shared ML-DSA-44 and composite test vectors

Every SDK copies these files into its own tests and must agree byte for byte with kernel `pqsig`
(authfi-regional-kernel, `pqsig`, circl v1.6.5 behind it). Tokens were signed with kernel `pqsig` from main
(45e5bba) by a throwaway generator that is not committed.

## Files

| file | what it is |
|---|---|
| `kat-rfc10073-mldsa44-ed25519.json` | The kernel's RFC 10073 composite known answer, verbatim (`pqsig/rfc10073_mldsa44_ed25519_kat.json`). Standard base64. `s` verifies over `m` with empty context, `sWithContext` with `ctx`. `sk` is the 64-byte composite seed, `pk` the 1344-byte public key. |
| `kat-wycheproof-mldsa44-verify.json` | C2SP Wycheproof ML-DSA-44 verify cases (valid and invalid), as shipped in circl v1.6.5. |
| `kat-acvp-mldsa-keygen.json` | NIST ACVP ML-DSA keyGen (seed to public key); use the `ML-DSA-44` entries. |
| `kat-kernel-generated.json` | Deterministic seeds, public keys and kernel signatures for ML-DSA-44 and the composite (hex). Signing is hedged: verify signatures, never compare their bytes; the public key derived from the seed must match exactly. |
| `jwks-classical.json` | Classical JWKS (ES256 keys `es-1` and `pq-comp-classical`). |
| `jwks-pq.json` | PQ JWKS: `kty AKP`, ML-DSA-44 (kid `pq-44`) and ML-DSA-44-Ed25519 (kid `pq-comp`), `pub` base64url. |
| `pinning.json` | Per-app algorithm pinning and downgrade cases: 13 `cases` (token, `pin`, valid or refused) and 3 `invalid_pins` (configuration errors), plus an RS256 key (`extra_classical_keys`, merge into the classical JWKS) and an RS256 token. Tokens named in `cases` by value, not by file. |
| `tokens.json` | 30 signed JWTs, each with `valid`, the JWKS set it is checked against and a note. |

## Rules the vectors encode

- **The app pins the algorithm; the token never chooses it** (token-crypto-architecture.md section 7 and 8). The verifier is configured with the algorithms of the app; default (none named) is classical only: RS256, ES256, EdDSA. Naming a PQ algorithm pins the verifier to the named ones, and classical passes only if also named (migration window). A token whose `alg` is not in the pin is refused before any key is fetched. `pinning.json` holds the downgrade cases (an RS256 token at an app pinned to composite is refused). `tokens.json` is checked with the pin `ES256, ML-DSA-44, ML-DSA-44-Ed25519`.
- Allow-list for `tokens.json`: `ES256`, `ML-DSA-44`, `ML-DSA-44-Ed25519`. Everything else (`none`, `HS256`, `ML-DSA-65`, `ML-DSA-44-ES256`, lower-case spellings) is refused.
- JWS signing input is `base64url(header) "." base64url(payload)`. Pure ML-DSA and the composite sign it with an empty context. Composite signature = ML-DSA-44 (2420 B) then Ed25519 (64 B) = 2484 B, and both halves must verify.
- ML-DSA and composite keys are found only in the PQ JWKS, by `kid`. A composite `alg` never falls back to a classical key, and `alg` must match the key's type.
- Composite JWK form (draft-ietf-jose-pq-composite-sigs-07, the form kms publishes; `jwks-pq.json` holds it): `{"kty":"AKP","alg":"ML-DSA-44-Ed25519","kid":..,"use":"sig","pub": base64url(ML-DSA-44 key 1312 B || Ed25519 key 32 B)}`. A JWK carrying `priv` is refused.
- Valid tokens expire 2100-01-01 (exp 4102444800); `*_expired` tokens have exp 1700000100.
- `jwks: "classical"` means the PQ JWKS fetch failed or is empty: refuse the token (fail closed).
- Claims of every token: `iss` `https://vectors.authfi.test`, `aud` `vectors-api`, `sub` `user-1`, `tenant_id` `tenant-vectors-1`, `iat` 1700000000, `scope` `read`; header `typ` is `at+jwt`.

## Reserved: JWE vectors

JWE vectors (three key-management modes, tampered tag, wrong key, unsigned payload) are added later in `jwe/`. Leave a
`testdata/pq/jwe/` path free in each SDK; nothing there is read today.

## Notes for the SDK lanes

Copy this directory unchanged into your tests (the Go and Node lanes did: `testdata/pq`). Every file is data; the
tests decide pass or refuse by `valid` and `reject`. SDKs have no "verify one half" function: the composite is one key
and one call.
