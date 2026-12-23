module github.com/moolivkkr/opentelemetry-custom/test/idperf

go 1.26

require (
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
	github.com/vertix/identity-platform/identity v0.0.0
)

require (
	github.com/go-jose/go-jose/v4 v4.1.6 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	golang.org/x/crypto v0.53.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../../internal/tokencrypto

replace github.com/vertix/identity-platform/identity => ../../third_party/identity-platform/identity
