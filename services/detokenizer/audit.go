package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// AuditRecord is one reveal attempt. It never contains the revealed value or the token itself
// (only its SHA-256), so the audit log is not a second copy of the PII.
type AuditRecord struct {
	Time        time.Time `json:"time"`
	Tenant      string    `json:"tenant,omitempty"`
	Principal   string    `json:"principal"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	CaseID      string    `json:"case_id,omitempty"`
	Class       string    `json:"class,omitempty"`
	KeyVersion  int       `json:"key_version,omitempty"`
	DEKID       string    `json:"dek_id,omitempty"`
	Producer    string    `json:"producer,omitempty"`
	TokenSHA256 string    `json:"token_sha256,omitempty"`
	Outcome     string    `json:"outcome"` // revealed | denied | error
	Reason      string    `json:"reason,omitempty"`
}

type Auditor struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func NewAuditor(w io.Writer) *Auditor { return &Auditor{enc: json.NewEncoder(w)} }

func (a *Auditor) Log(r AuditRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.enc.Encode(r)
}

func tokenHash(tok string) string {
	if tok == "" {
		return ""
	}
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:])
}
