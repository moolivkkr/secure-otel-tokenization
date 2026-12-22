package tokencrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"errors"
	"fmt"
	"sync"
)

// Opener reveals tokens. Only the detokenization service holds one: it has the reveal private
// keys. It caches unwrapped DEKs in memory.
type Opener struct {
	mu   sync.RWMutex
	priv map[string]hpke.PrivateKey // "class/vN"
	deks map[string]cipher.AEAD     // dek id -> AEAD
}

func NewOpener() *Opener {
	return &Opener{priv: map[string]hpke.PrivateKey{}, deks: map[string]cipher.AEAD{}}
}

func keyID(class string, version int) string { return fmt.Sprintf("%s/v%d", class, version) }

// AddKey registers a reveal private key.
func (o *Opener) AddKey(class string, version int, k hpke.PrivateKey) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.priv[keyID(class, version)] = k
}

// CheckDEK verifies a wrapped DEK opens with our keys before it is accepted into the registry,
// so a registry entry can never be garbage or wrapped to someone else's key.
func (o *Opener) CheckDEK(w WrappedDEK) error {
	_, err := o.unwrap(w)
	return err
}

var (
	ErrUnknownDEK = errors.New("unknown data key")
	ErrTampered   = errors.New("token does not decrypt (tampered or wrong key)")
)

// Reveal decrypts tok. lookup returns the wrapped DEK registered under an id.
func (o *Opener) Reveal(tok string, lookup func(id string) (WrappedDEK, bool)) (string, *Parsed, error) {
	p, err := Parse(tok)
	if err != nil {
		return "", nil, err
	}
	o.mu.RLock()
	gcm := o.deks[p.DEKID]
	o.mu.RUnlock()
	if gcm == nil {
		w, ok := lookup(p.DEKID)
		if !ok {
			return "", p, ErrUnknownDEK
		}
		if w.Class != p.Class || w.Version != p.Version {
			return "", p, ErrTampered
		}
		if gcm, err = o.unwrap(w); err != nil {
			return "", p, err
		}
		o.mu.Lock()
		o.deks[p.DEKID] = gcm
		o.mu.Unlock()
	}
	nonce, ct := p.ciphertext[:nonceBytes], p.ciphertext[nonceBytes:]
	pt, err := gcm.Open(nil, nonce, ct, []byte(p.aad))
	if err != nil {
		return "", p, ErrTampered
	}
	return string(pt), p, nil
}

func (o *Opener) unwrap(w WrappedDEK) (cipher.AEAD, error) {
	o.mu.RLock()
	priv := o.priv[keyID(w.Class, w.Version)]
	o.mu.RUnlock()
	if priv == nil {
		return nil, fmt.Errorf("no reveal key for %s", keyID(w.Class, w.Version))
	}
	if priv.KEM().ID() != w.KEM {
		return nil, fmt.Errorf("data key uses KEM %#x, reveal key is %#x", w.KEM, priv.KEM().ID())
	}
	key, err := hpke.Open(priv, kdfFor(w.KEM), aead, dekInfo(w.Class, w.Version, w.ID), w.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap data key: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
