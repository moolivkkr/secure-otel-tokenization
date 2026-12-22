package tokencrypto

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Suite for new keys: HPKE (RFC 9180) with the hybrid post-quantum KEM ML-KEM-1024 + P-384
// (draft-ietf-hpke-pq, KEM 0x0051), HKDF-SHA384 and AES-256-GCM. The KEM id is recorded with every
// wrapped DEK and fixes the KDF, so keys wrapped under the earlier DHKEM(X25519) + HKDF-SHA256
// suite still open.
var aead = hpke.AES256GCM()

// KEM ids.
const (
	KEMX25519        uint16 = 0x0020 // DHKEM(X25519, HKDF-SHA256): the original suite, open-only
	KEMMLKEM1024P384 uint16 = 0x0051 // MLKEM1024-P384 hybrid: default for new key pairs
)

// DefaultKEM is the KEM for new key pairs.
func DefaultKEM() hpke.KEM { return hpke.MLKEM1024P384() }

// kdfFor returns the KDF paired with a KEM: HKDF-SHA256 for the original X25519 suite, HKDF-SHA384
// for every post-quantum suite.
func kdfFor(kem uint16) hpke.KDF {
	if kem == KEMX25519 {
		return hpke.HKDFSHA256()
	}
	return hpke.HKDFSHA384()
}

// LegacyKEM is the original suite, kept so tests can prove old registry entries still open.
func LegacyKEM() hpke.KEM { return hpke.DHKEM(ecdh.X25519()) }

// ClassKeys is what an agent holds for one data class: the reveal public key and, optionally,
// the index key. Neither lets the agent reveal a token.
type ClassKeys struct {
	Class        string
	Version      int
	RevealPublic hpke.PublicKey
	IndexKey     []byte
}

// WrappedDEK is a data key wrapped to a class reveal key. It is safe to store and transmit:
// only the reveal private key opens it.
type WrappedDEK struct {
	ID       string    `json:"id"`
	Class    string    `json:"class"`
	Version  int       `json:"version"`
	KEM      uint16    `json:"kem"`
	Wrapped  []byte    `json:"wrapped"`
	Producer string    `json:"producer"`
	Created  time.Time `json:"created"`
}

// KeyProvider supplies agent-side keys and accepts DEK registrations. Dev: static keyset +
// loopback registry. Later: Vault + detokenizer, authenticated with Athenz workload identity.
type KeyProvider interface {
	ClassKeys(ctx context.Context, class string) (*ClassKeys, error)
	RegisterDEK(ctx context.Context, w WrappedDEK) error
}

// ProducerSource is implemented by key providers that know the agent's verified identity. Its
// value labels every registered DEK, and the detokenizer checks it against the caller, so it must
// be exactly what the caller authenticates as (Athenz: "<principal>/<instance-id>").
type ProducerSource interface {
	Producer() string
}

// --- Static dev keysets -------------------------------------------------------------------
// Static key files break NFR-SEC-01 (no tokenization keys on disk) and exist only so the flow can
// be tested before the Athenz/Vault platform exists. They are generated into _build/, never
// committed, and only dev-only components read them.

type AgentKeyset struct {
	Classes []AgentClassKey `json:"classes"`
}

type AgentClassKey struct {
	Class   string `json:"class"`
	Version int    `json:"version"`
	KEM     uint16 `json:"kem"`
	Public  []byte `json:"public"`
	Index   []byte `json:"index,omitempty"`
}

type ServiceKeyset struct {
	Classes []ServiceClassKey `json:"classes"`
}

type ServiceClassKey struct {
	Class   string `json:"class"`
	Version int    `json:"version"`
	KEM     uint16 `json:"kem"`
	Private []byte `json:"private"`
}

// GenerateKeysets creates one reveal key pair and one index key per class.
func GenerateKeysets(classes []string, version int) (*AgentKeyset, *ServiceKeyset, error) {
	return GenerateKeysetsWith(DefaultKEM(), classes, version)
}

// GenerateKeysetsWith is GenerateKeysets for a given KEM.
func GenerateKeysetsWith(kem hpke.KEM, classes []string, version int) (*AgentKeyset, *ServiceKeyset, error) {
	a, s := &AgentKeyset{}, &ServiceKeyset{}
	for _, c := range classes {
		priv, err := kem.GenerateKey()
		if err != nil {
			return nil, nil, err
		}
		privBytes, err := priv.Bytes()
		if err != nil {
			return nil, nil, err
		}
		idx := make([]byte, 32)
		if _, err := rand.Read(idx); err != nil {
			return nil, nil, err
		}
		a.Classes = append(a.Classes, AgentClassKey{Class: c, Version: version, KEM: kem.ID(), Public: priv.PublicKey().Bytes(), Index: idx})
		s.Classes = append(s.Classes, ServiceClassKey{Class: c, Version: version, KEM: kem.ID(), Private: privBytes})
	}
	return a, s, nil
}

// WriteJSON writes v with owner-only permissions.
func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// LoadAgentKeys reads an agent keyset into ClassKeys by class (latest version wins).
func LoadAgentKeys(path string) (map[string]*ClassKeys, error) {
	var ks AgentKeyset
	if err := readJSON(path, &ks); err != nil {
		return nil, fmt.Errorf("agent keyset: %w", err)
	}
	out := map[string]*ClassKeys{}
	for _, k := range ks.Classes {
		kem, err := hpke.NewKEM(k.KEM)
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", k.Class, err)
		}
		pub, err := kem.NewPublicKey(k.Public)
		if err != nil {
			return nil, fmt.Errorf("class %s public key: %w", k.Class, err)
		}
		if len(k.Index) != 0 && len(k.Index) < 32 {
			return nil, fmt.Errorf("class %s: index key must be at least 32 bytes", k.Class)
		}
		if cur, ok := out[k.Class]; !ok || k.Version > cur.Version {
			out[k.Class] = &ClassKeys{Class: k.Class, Version: k.Version, RevealPublic: pub, IndexKey: k.Index}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("agent keyset has no classes")
	}
	return out, nil
}

// LoadServiceKeys reads a service keyset into an Opener.
func LoadServiceKeys(path string) (*Opener, error) {
	var ks ServiceKeyset
	if err := readJSON(path, &ks); err != nil {
		return nil, fmt.Errorf("service keyset: %w", err)
	}
	o := NewOpener()
	for _, k := range ks.Classes {
		kem, err := hpke.NewKEM(k.KEM)
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", k.Class, err)
		}
		priv, err := kem.NewPrivateKey(k.Private)
		if err != nil {
			return nil, fmt.Errorf("class %s private key: %w", k.Class, err)
		}
		o.AddKey(k.Class, k.Version, priv)
	}
	return o, nil
}

// ParseClassKeys builds ClassKeys from their wire form (base64 public key and index key), as
// served by the detokenizer's GET /v1/keys/{class}.
func ParseClassKeys(class string, version int, kemID uint16, revealPublicB64, indexKeyB64 string) (*ClassKeys, error) {
	kem, err := hpke.NewKEM(kemID)
	if err != nil {
		return nil, fmt.Errorf("class %s: %w", class, err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(revealPublicB64)
	if err != nil {
		return nil, fmt.Errorf("class %s public key: %w", class, err)
	}
	pub, err := kem.NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("class %s public key: %w", class, err)
	}
	var idx []byte
	if indexKeyB64 != "" {
		if idx, err = base64.StdEncoding.DecodeString(indexKeyB64); err != nil || len(idx) < 32 {
			return nil, fmt.Errorf("class %s: index key must be at least 32 bytes", class)
		}
	}
	return &ClassKeys{Class: class, Version: version, RevealPublic: pub, IndexKey: idx}, nil
}
