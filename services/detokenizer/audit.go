package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// AuditRecord is one reveal attempt. It never contains the revealed value or the token itself
// (only its SHA-256), so the audit log is not a second copy of the PII.
type AuditRecord struct {
	Time        time.Time `json:"time"`
	Tenant      string    `json:"tenant,omitempty"`
	Principal   string    `json:"principal"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	TLSKex      string    `json:"tls_kex,omitempty"` // negotiated key exchange group
	CaseID      string    `json:"case_id,omitempty"`
	Class       string    `json:"class,omitempty"`
	KeyVersion  int       `json:"key_version,omitempty"`
	DEKID       string    `json:"dek_id,omitempty"`
	Producer    string    `json:"producer,omitempty"`
	TokenSHA256 string    `json:"token_sha256,omitempty"`
	Delegate    string    `json:"delegate,omitempty"` // service that acted for Principal
	QueryID     string    `json:"query_id,omitempty"`
	Action      string    `json:"action,omitempty"` // reveal | search
	Count       int       `json:"count,omitempty"`  // values this record stands for, when not one token
	Outcome     string    `json:"outcome"`          // revealed | indexed | denied | error
	Reason      string    `json:"reason,omitempty"`
}

// fromToken fills in what a well-formed token says about itself.
func (r *AuditRecord) fromToken(tok string, p *tokencrypto.Parsed, t *Tenant) {
	r.TokenSHA256 = tokenHash(tok)
	r.fromParsed(p, t)
}

func (r *AuditRecord) fromParsed(p *tokencrypto.Parsed, t *Tenant) {
	r.Class, r.KeyVersion, r.DEKID = p.Class, p.Version, p.DEKID
	if t != nil {
		if dek, ok := t.Registry.Get(p.DEKID); ok {
			r.Producer = dek.Producer
		}
	}
}

type Auditor struct {
	mu   sync.Mutex
	w    io.Writer
	torn bool // the last write failed and may have left part of a line
}

func NewAuditor(w io.Writer) *Auditor { return &Auditor{w: w} }

// Log appends the records with one write. Callers must not release a value unless it returns nil.
func (a *Auditor) Log(recs ...AuditRecord) error {
	if len(recs) == 0 {
		return nil
	}
	data, err := encodeLines(recs)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.torn { // keep the next records off the broken line
		data = append([]byte{'\n'}, data...)
	}
	n, err := a.w.Write(data)
	if err == nil && n < len(data) {
		err = io.ErrShortWrite
	}
	a.torn = err != nil
	return err
}

// encodeLines is recs as JSON lines, in order. A batch reveal has thousands, and encoding them was
// most of its time, so parts are encoded on several CPUs.
func encodeLines(recs []AuditRecord) ([]byte, error) {
	type part struct {
		buf bytes.Buffer
		err error
	}
	parts := make([]part, (len(recs)+parallelMin-1)/parallelMin)
	parallel(len(parts), 1, func(lo, hi int) {
		for i := lo; i < hi; i++ {
			if len(parts) > 1 {
				parts[i].buf.Grow(parallelMin * 600) // a record is about 500 bytes
			}
			enc := json.NewEncoder(&parts[i].buf)
			for j := i * parallelMin; j < min((i+1)*parallelMin, len(recs)) && parts[i].err == nil; j++ {
				parts[i].err = enc.Encode(&recs[j])
			}
		}
	})
	if len(parts) == 1 {
		return parts[0].buf.Bytes(), parts[0].err
	}
	size := 0
	for i := range parts {
		if parts[i].err != nil {
			return nil, parts[i].err
		}
		size += parts[i].buf.Len()
	}
	data := make([]byte, 0, size)
	for i := range parts {
		data = append(data, parts[i].buf.Bytes()...)
	}
	return data, nil
}

func tokenHash(tok string) string {
	if tok == "" {
		return ""
	}
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:])
}
