module github.com/authfi/authfi-go-sdk/tpm

go 1.24.0

require (
	github.com/authfi/authfi-go-sdk v0.0.0
	github.com/google/go-attestation v0.6.4
	golang.org/x/oauth2 v0.21.0
)

require (
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/stretchr/testify v1.9.0 // indirect
	go.opentelemetry.io/otel v1.24.0 // indirect
	go.opentelemetry.io/otel/trace v1.24.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
)

// Local development: resolves the core module from this repository. A tagged release of this module
// drops the replace and requires the core release that has agent.WithInstanceKey.
replace github.com/authfi/authfi-go-sdk => ../
