// Package rulepacks embeds the rule packs shipped with the processors.
package rulepacks

import _ "embed"

// Default is the default credentials + PII rule pack (YAML) used by patternredact.
//
//go:embed default.yaml
var Default []byte

// PII is the tokenization rule pack (YAML) used by the tokenize processor.
//
//go:embed pii.yaml
var PII []byte
