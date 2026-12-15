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
| `tokens.json` | 30 signed JWTs, each with `valid`, the JWKS set it is checked against and a note. |

## Rules the vectors encode

- Allow-list: `ES256`, `ML-DSA-44`, `ML-DSA-44-Ed25519`. Everything else (`none`, `HS256`, `ML-DSA-65`, `ML-DSA-44-ES256`, lower-case spellings) is refused.
- JWS signing input is `base64url(header) "." base64url(payload)`. Pure ML-DSA and the composite sign it with an empty context. Composite signature = ML-DSA-44 (2420 B) then Ed25519 (64 B) = 2484 B, and both halves must verify.
- ML-DSA and composite keys are found only in the PQ JWKS, by `kid`. A composite `alg` never falls back to a classical key, and `alg` must match the key's type.
- Composite JWK form: `{"kty":"AKP","alg":"ML-DSA-44-Ed25519","kid":..,"use":"sig","pub": base64url(ML-DSA-44 key 1312 B || Ed25519 key 32 B)}`. Kernel `PublicJWK` does not emit this yet (it refuses composite), so kms and identity must publish exactly this shape.
- Valid tokens expire 2100-01-01 (exp 4102444800); `*_expired` tokens have exp 1700000100.
- `jwks: "classical"` means the PQ JWKS fetch failed or is empty: refuse the token (fail closed).
- Claims of every token: `iss` `https://vectors.authfi.test`, `aud` `vectors-api`, `sub` `user-1`, `tenant_id` `tenant-vectors-1`, `iat` 1700000000, `scope` `read`; header `typ` is `at+jwt`.
