module github.com/moolivkkr/opentelemetry-custom/internal/kmskeys

go 1.26

require (
	github.com/aws/aws-sdk-go-v2 v1.51.1
	github.com/aws/aws-sdk-go-v2/credentials v1.22.2
	github.com/aws/aws-sdk-go-v2/service/kms v1.65.2
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.19 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.19 // indirect
	github.com/aws/smithy-go v1.31.2 // indirect
	github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto v0.0.0
)

replace github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto => ../tokencrypto
