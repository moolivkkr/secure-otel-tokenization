module github.com/moolivkkr/opentelemetry-custom/test/integration

go 1.26.0

require (
	github.com/moolivkkr/opentelemetry-custom/internal/patternengine v0.0.0
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
)

require go.yaml.in/yaml/v3 v3.0.4

replace github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor => ../../components/processor/patternredactprocessor

replace github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor => ../../components/processor/tokenizeprocessor

replace github.com/moolivkkr/opentelemetry-custom/internal/patternengine => ../../internal/patternengine

replace github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk => ../../internal/pdatawalk

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../../internal/tokencrypto
