# AuthFI Go SDK: machine enrolment with a TPM

This module gives a machine outside the cloud an identity that cannot be forged and cannot be copied to another
machine. The machine proves to AuthFI that its key was made inside its own TPM 2.0, a person approves the machine in
the console, and from then on the workload on it signs in with a DPoP-bound token whose key never leaves the TPM.

It works on Linux (`/dev/tpmrm0`, falling back to `/dev/tpm0`) and Windows (TPM Base Services). A host with no TPM
enrols as a **software machine**: the same flow with a key in a file, shown as software everywhere it appears. On any
other platform `tpm.Open` returns `tpm.ErrNoTPM`, and the software mode still works.

## Install

```
go install github.com/authfi/authfi-go-sdk/tpm/cmd/authfi-machine@latest
```

or build it without cgo for the machine it runs on:

```
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o authfi-machine ./cmd/authfi-machine
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o authfi-machine.exe ./cmd/authfi-machine
```

In your own program: `go get github.com/authfi/authfi-go-sdk/tpm`.

## Enrol a machine

1. In the console, open Agents, then Machines, and make an enrolment token. It is shown once, works once and expires
   (24 hours by default, 7 days at most).
2. On the machine, run enrol with the token in the environment (it is never taken from the command line, so it does
   not reach shell history or the process list):

   Linux, as an account that may use `/dev/tpmrm0` (the `tss` group on most distributions):

   ```
   export AUTHFI_ENROL_TOKEN='<token>'
   authfi-machine enrol --issuer https://acme.authfi.io
   ```

   Windows, from an elevated PowerShell:

   ```
   $env:AUTHFI_ENROL_TOKEN = '<token>'
   authfi-machine.exe enrol --issuer https://acme.authfi.io
   ```

   The command makes an attestation key and a workload key in the TPM, has the TPM prove both, and prints:

   ```
   The request is pending. A person approves it in the console after comparing:
     EK   3f2a 91c0 ... (16 groups of four)
     AK   b7d1 04ee ...
     key  gk3R...
   ```

3. A person with the permission to manage agents opens the machine in the console, compares the EK and AK
   fingerprints with the ones printed on the machine, and approves it. `enrol` returns when the decision is made.
   `--no-wait` returns at once; `authfi-machine status` asks for the decision later.

A physical TPM's endorsement key certificate usually needs its intermediate certificates to reach a vendor root. The
command fetches them from the certificate's CA Issuers addresses (at most four certificates, http or https, 5 seconds
and 64 KiB each, eight addresses and 20 seconds in all, no redirect to another host) and sends them with the
enrolment; only the address without its query is ever shown. The address a connection is really made to is checked:
loopback, link-local, unspecified and multicast addresses are never fetched, and private addresses (RFC 1918, unique
local) are fetched only with `--allow-private-aia` (`EnrolConfig.AllowPrivateAIA`), for an internal PKI that serves its
intermediates from inside the network. On a host with no outbound access give them yourself with `--ek-chain-file intermediates.pem`
(`--no-chain-fetch` turns fetching off).

The blobs are saved in `/var/lib/authfi/tpm` on Linux and `%ProgramData%\AuthFI\tpm` on Windows (change it with
`--state`), readable by their owner only (on Windows by SYSTEM, Administrators and the enrolling account). They are
wrapped by the TPM that made them: copied to another machine they do not load, and that machine enrols as its own
pending machine with its own fingerprints.

No TPM on the host:

```
authfi-machine enrol --software --issuer https://acme.authfi.io
```

A project can be set to accept hardware machines only; a software machine is then refused.

## What the approver compares

| on the machine | in the console |
|---|---|
| `EK` | the EK SHA-256: the SHA-256 of the endorsement key's PKIX DER public key, in groups of four characters |
| `AK` | the AK SHA-256: the SHA-256 of the attestation key's TPMT_PUBLIC bytes, in groups of four characters |
| `key` | the key thumbprint (RFC 7638), which is the `cnf.jkt` of every token the machine gets |

`authfi-machine fingerprints` prints them again at any time. The console also shows how the endorsement key was
trusted (vendor root, the project's own root, or pinned by a person) and the machine's custody: hardware for a TPM
machine, software for a machine without one. The platform decides the custody; this module never states it.

## Use the machine in a workload

Register the agent in the console with a device binding that names the machine. The workload then signs in with the
TPM key as its instance key:

```go
import (
	"github.com/authfi/authfi-go-sdk/agent"
	_ "github.com/authfi/authfi-go-sdk/tpm" // registers AUTHFI_TPM_STATE
)

// AUTHFI_ISSUER, AUTHFI_AGENT_ID, AUTHFI_CONFIG_VERSION, AUTHFI_CONFIG_DIGEST and
// AUTHFI_TPM_STATE (the state directory) are set in the environment.
a, err := agent.NewInstanceFromEnv()
rt, err := a.DPoPTransport(nil, "https://api.example.com")
resp, err := (&http.Client{Transport: rt}).Get("https://api.example.com/v1/things")
```

or in code:

```go
m, err := tpm.Load("/var/lib/authfi/tpm")
defer m.Close()
ev, err := tpm.Evidence(m)
a, err := agent.NewInstance(issuer, agentID, ev, agent.Configuration{Version: 3, Digest: "sha256:..."},
	agent.WithInstanceKey(m.Key()))
```

The DPoP proofs and the device signature are made inside the TPM, so a token from this machine cannot be used from
another. `m.Key()` is an `*agent.Key` whose signer is the TPM; it cannot be written to a file.

To check a machine end to end without writing code:

```
authfi-machine attest-and-call --issuer https://acme.authfi.io --agent-id agt_... \
    --url https://api.example.com/ping --config-version 3 --config-digest sha256:...
```

It attests as the agent with the TPM key, calls the URL with the DPoP-bound token and prints the status line and the
token's `cnf.jkt` and `custody` claims. It prints nothing else from the response and never prints the token.

## The API

| call | what it does |
|---|---|
| `tpm.Open()` | opens the TPM; `tpm.ErrNoTPM` when there is none |
| `tpm.Enrol(ctx, tpm.EnrolConfig{Issuer, Token, StatePath, HTTPClient, Hostname})` | runs the enrolment and returns the `*tpm.Machine` |
| `tpm.Load(statePath)` | loads a saved machine; it fails on any other TPM |
| `tpm.Inspect(statePath, client)` | reads a saved machine without the TPM, to show fingerprints or ask for its state |
| `m.Key()` | the machine key as an `*agent.Key` signed by the TPM |
| `tpm.Evidence(m)` | the machine's device evidence for `agent.NewInstance` |
| `m.Fingerprints()` | EK, AK and key fingerprints |
| `m.Refresh(ctx)`, `m.Wait(ctx, interval)` | ask the platform for the state; wait for a decision |

Refusals are `*tpm.RefusedError` with the status, the error code and the stable reason (`token_used`, `certify_stale`
and so on). A person's decision against the machine is `*tpm.DecisionError`. No token, secret, key blob or private key
is ever logged or put in an error.

## Develop

This module is in the same repository as the core module and resolves it with a `replace` in `go.mod`
(`replace github.com/authfi/authfi-go-sdk => ../`), so changes to both are tested together. A tagged release of this
module requires the tagged core release instead.

```
cd tpm
go test -race ./...
```

The module is licensed under Apache-2.0; `NOTICE` lists the Google libraries it uses.
