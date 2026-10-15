// Package rulepacks embeds the rule packs shipped with the processor.
package rulepacks

import _ "embed"

// Default is the default credentials + PII rule pack (YAML).
//
//go:embed default.yaml
var Default []byte
