module github.com/moolivkkr/opentelemetry-custom/services/detokenizer

go 1.26

require (
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
	go.yaml.in/yaml/v3 v3.0.4
)

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../../internal/tokencrypto
