module github.com/moolivkkr/opentelemetry-custom/services/detokenizer

go 1.26

require (
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
	github.com/vertix/identity-platform/identity v0.0.0
	go.yaml.in/yaml/v3 v3.0.4
)

require (
	github.com/aws/aws-sdk-go-v2 v1.51.1
	github.com/aws/aws-sdk-go-v2/config v1.34.2
	github.com/aws/aws-sdk-go-v2/service/kms v1.65.2
	github.com/go-jose/go-jose/v4 v4.1.6
)

require (
	github.com/aws/aws-sdk-go-v2/credentials v1.22.2 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.31 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.19 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.2 // indirect
	github.com/aws/smithy-go v1.31.2 // indirect
)

require (
	github.com/moolivkkr/opentelemetry-custom/internal/kmskeys v0.0.0
	golang.org/x/crypto v0.53.0 // indirect
)

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../../internal/tokencrypto

replace github.com/vertix/identity-platform/identity => ../../third_party/identity-platform/identity

replace github.com/moolivkkr/opentelemetry-custom/internal/kmskeys => ../../internal/kmskeys
