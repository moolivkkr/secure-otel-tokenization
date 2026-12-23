package athenz

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"time"
)

// FileCertificate returns a TokenProviderConfig.Certificate getter that loads a certificate chain + key
// written by identity-agent (e.g. /run/identity/cert.pem, key.pem) and reloads them when either file
// changes (mtime/size), so tokens are always requested with — and bound to — the current certificate.
// On a reload error (e.g. a refresh mid-write) the previous pair is kept.
func FileCertificate(certPath, keyPath string) func() (*tls.Certificate, error) {
	var (
		mu      sync.Mutex
		cur     *tls.Certificate
		certSig string
		keySig  string
	)
	sig := func(p string) (string, error) {
		st, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d/%d", st.ModTime().UnixNano(), st.Size()), nil
	}
	return func() (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		cs, err1 := sig(certPath)
		ks, err2 := sig(keyPath)
		if err1 == nil && err2 == nil && cur != nil && cs == certSig && ks == keySig {
			return cur, nil
		}
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			if cur != nil && cur.Leaf != nil && time.Now().Before(cur.Leaf.NotAfter) {
				return cur, nil // keep the previous, still-valid pair
			}
			return nil, fmt.Errorf("athenz: load %s/%s: %w", certPath, keyPath, err)
		}
		if pair.Leaf == nil {
			if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
				return nil, err
			}
		}
		cur, certSig, keySig = &pair, cs, ks
		return cur, nil
	}
}
