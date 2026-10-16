module github.com/moolivkkr/opentelemetry-custom/services/detokenizer

go 1.26

require (
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
	github.com/vertix/identity-platform/identity v0.0.0
	go.yaml.in/yaml/v3 v3.0.4
)

require github.com/go-jose/go-jose/v4 v4.1.4

require golang.org/x/crypto v0.53.0 // indirect

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../../internal/tokencrypto

replace github.com/vertix/identity-platform/identity => ../../../../identity-platform/identity
