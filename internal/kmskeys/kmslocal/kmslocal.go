// Package kmslocal is a local AWS KMS for development and end-to-end tests. It speaks the AWS KMS
// wire protocol (JSON 1.1, X-Amz-Target: TrentService.<Operation>), so the unmodified AWS SDK
// client talks to it through an endpoint override, and switching to AWS KMS is a configuration
// change: drop the endpoint, use real credentials.
//
// It implements the operations this project uses, with the behaviour AWS documents:
//
//   - CreateKey, DescribeKey: ML_KEM_1024 (ENCAPSULATE_DECAPSULATE), ECC_NIST_P384 (KEY_AGREEMENT),
//     SYMMETRIC_DEFAULT (ENCRYPT_DECRYPT);
//   - GetPublicKey: DER SubjectPublicKeyInfo;
//   - Decapsulate: ML-KEM-1024 with implicit rejection (a wrong ciphertext yields an unrelated secret);
//   - DeriveSharedSecret: the raw ECDH shared secret (no KDF applied);
//   - GenerateDataKeyWithoutPlaintext, Decrypt: AES-256-GCM, bound to the encryption context.
//
// Permissions: an optional policy maps access key IDs to the kms:* actions they may call, so the
// admin/service split can be exercised locally. The emulator reads the access key ID from the
// SigV4 Authorization header but does not verify the signature: it checks who claims to call, not
// that they hold the secret. Key material is kept in a state file (0600). Never use it in production.
package kmslocal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Key is one key and its material, as kept in the state file.
type Key struct {
	ID          string    `json:"id"`
	Spec        string    `json:"spec"`
	Usage       string    `json:"usage"`
	Description string    `json:"description,omitempty"`
	Created     time.Time `json:"created"`
	Material    []byte    `json:"material"` // ML-KEM seed (64 B), P-384 scalar (48 B) or AES-256 key (32 B)
}

// Policy maps an access key ID to the actions ("kms:Decapsulate", "kms:*", ...) it may call.
// A nil policy allows everything.
type Policy map[string][]string

// Server is a local KMS.
type Server struct {
	Region, Account string

	mu     sync.Mutex
	keys   map[string]*Key
	state  string
	policy Policy
	calls  map[string]int
}

// New opens (or creates) the state file; state "" keeps keys in memory only.
func New(state, region, account string, policy Policy) (*Server, error) {
	s := &Server{Region: region, Account: account, keys: map[string]*Key{}, state: state, policy: policy, calls: map[string]int{}}
	if state == "" {
		return s, nil
	}
	b, err := os.ReadFile(state)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var ks []*Key
	if err := json.Unmarshal(b, &ks); err != nil {
		return nil, fmt.Errorf("state %s: %w", state, err)
	}
	for _, k := range ks {
		s.keys[k.ID] = k
	}
	return s, nil
}

// LoadPolicy reads a policy file: {"<access key id>": ["kms:CreateKey", ...], ...}.
func LoadPolicy(path string) (Policy, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	return p, json.Unmarshal(b, &p)
}

// Calls returns how many successful calls each operation has served.
func (s *Server) Calls() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.calls {
		out[k] = v
	}
	return out
}

func (s *Server) save() error {
	if s.state == "" {
		return nil
	}
	ks := make([]*Key, 0, len(s.keys))
	for _, k := range s.keys {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].Created.Before(ks[j].Created) })
	b, err := json.MarshalIndent(ks, "", " ")
	if err != nil {
		return err
	}
	tmp := s.state + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.state)
}

func (s *Server) arn(id string) string {
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", s.Region, s.Account, id)
}

// kmsError is returned to the client as an AWS JSON error.
type kmsError struct{ Type, Msg string }

func (e *kmsError) Error() string { return e.Type + ": " + e.Msg }

func fail(typ, format string, a ...any) error { return &kmsError{typ, fmt.Sprintf(format, a...)} }

var arnRe = regexp.MustCompile(`^arn:aws:kms:([^:]+):([^:]+):key/(.+)$`)

// lookup resolves a key ID or key ARN. Caller holds s.mu.
func (s *Server) lookup(ref string) (*Key, error) {
	id := ref
	if m := arnRe.FindStringSubmatch(ref); m != nil {
		if m[1] != s.Region || m[2] != s.Account {
			return nil, fail("NotFoundException", "Key '%s' does not exist", ref)
		}
		id = m[3]
	}
	k, ok := s.keys[id]
	if !ok {
		return nil, fail("NotFoundException", "Key '%s' does not exist", ref)
	}
	return k, nil
}

func (s *Server) usable(ref, usage string) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.lookup(ref)
	if err != nil {
		return nil, err
	}
	if k.Usage != usage {
		return nil, fail("InvalidKeyUsageException", "%s key usage is %s, not %s", s.arn(k.ID), k.Usage, usage)
	}
	return k, nil
}

// --- HTTP --------------------------------------------------------------------------------------

var akidRe = regexp.MustCompile(`Credential=([^/]+)/`)

// ServeHTTP handles POST / with X-Amz-Target: TrentService.<Op>, and GET /_calls (call counts).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/_calls" {
		_ = json.NewEncoder(w).Encode(s.Calls())
		return
	}
	op, ok := strings.CutPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	if r.Method != http.MethodPost || !ok {
		http.Error(w, "not a KMS request", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, fail("ValidationException", "read body: %v", err))
		return
	}
	akid := ""
	if m := akidRe.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
		akid = m[1]
	}
	if err := s.authorize(akid, op); err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.dispatch(op, body)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.mu.Lock()
	s.calls[op]++
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) authorize(akid, op string) error {
	if s.policy == nil {
		return nil
	}
	for _, a := range s.policy[akid] {
		if a == "kms:*" || a == "kms:"+op {
			return nil
		}
	}
	return fail("AccessDeniedException", "User: %s is not authorized to perform: kms:%s", akid, op)
}

func writeErr(w http.ResponseWriter, err error) {
	var ke *kmsError
	if !errors.As(err, &ke) {
		ke = &kmsError{"KMSInternalException", err.Error()}
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-ErrorType", ke.Type)
	code := http.StatusBadRequest
	if ke.Type == "KMSInternalException" {
		code = http.StatusInternalServerError
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": ke.Type, "message": ke.Msg})
}

func (s *Server) dispatch(op string, body []byte) (any, error) {
	decode := func(v any) error {
		if err := json.Unmarshal(body, v); err != nil {
			return fail("ValidationException", "%v", err)
		}
		return nil
	}
	switch op {
	case "CreateKey":
		var in createKeyIn
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.createKey(in)
	case "DescribeKey":
		var in keyRef
		if err := decode(&in); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		k, err := s.lookup(in.KeyId)
		if err != nil {
			return nil, err
		}
		return map[string]any{"KeyMetadata": s.meta(k)}, nil
	case "GetPublicKey":
		var in keyRef
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.getPublicKey(in.KeyId)
	case "Decapsulate":
		var in decapsulateIn
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.decapsulate(in)
	case "DeriveSharedSecret":
		var in deriveIn
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.derive(in)
	case "GenerateDataKeyWithoutPlaintext":
		var in genIn
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.generate(in)
	case "Decrypt":
		var in decryptIn
		if err := decode(&in); err != nil {
			return nil, err
		}
		return s.decrypt(in)
	}
	return nil, fail("UnsupportedOperationException", "kmslocal does not implement %s", op)
}

// --- operations --------------------------------------------------------------------------------

type keyRef struct{ KeyId string }

type createKeyIn struct{ KeySpec, KeyUsage, Description string }

func (s *Server) meta(k *Key) map[string]any {
	m := map[string]any{"KeyId": k.ID, "Arn": s.arn(k.ID), "AWSAccountId": s.Account, "KeySpec": k.Spec,
		"KeyUsage": k.Usage, "KeyState": "Enabled", "Enabled": true, "KeyManager": "CUSTOMER", "Origin": "AWS_KMS",
		"CreationDate": float64(k.Created.UnixMilli()) / 1000, "Description": k.Description}
	switch k.Spec {
	case "ECC_NIST_P384":
		m["KeyAgreementAlgorithms"] = []string{"ECDH"}
	case "SYMMETRIC_DEFAULT":
		m["EncryptionAlgorithms"] = []string{"SYMMETRIC_DEFAULT"}
	}
	return m
}

func (s *Server) createKey(in createKeyIn) (any, error) {
	spec := in.KeySpec
	if spec == "" {
		spec = "SYMMETRIC_DEFAULT"
	}
	want := map[string]string{"ML_KEM_1024": "ENCAPSULATE_DECAPSULATE", "ECC_NIST_P384": "KEY_AGREEMENT", "SYMMETRIC_DEFAULT": "ENCRYPT_DECRYPT"}[spec]
	if want == "" {
		return nil, fail("UnsupportedOperationException", "kmslocal does not support KeySpec %s", spec)
	}
	usage := in.KeyUsage
	if usage == "" && spec == "SYMMETRIC_DEFAULT" {
		usage = want
	}
	if usage != want {
		return nil, fail("ValidationException", "KeyUsage %s is not valid for KeySpec %s", usage, spec)
	}
	var mat []byte
	switch spec {
	case "ML_KEM_1024":
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		mat = dk.Bytes()
	case "ECC_NIST_P384":
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		mat = k.Bytes()
	default:
		mat = make([]byte, 32)
		rand.Read(mat)
	}
	k := &Key{ID: uuid(), Spec: spec, Usage: usage, Description: in.Description, Created: time.Now().UTC(), Material: mat}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[k.ID] = k
	if err := s.save(); err != nil {
		delete(s.keys, k.ID)
		return nil, err
	}
	return map[string]any{"KeyMetadata": s.meta(k)}, nil
}

var oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

type spki struct {
	Algorithm struct{ Algorithm asn1.ObjectIdentifier }
	PublicKey asn1.BitString
}

func (s *Server) getPublicKey(ref string) (any, error) {
	s.mu.Lock()
	k, err := s.lookup(ref)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"KeyId": s.arn(k.ID), "KeySpec": k.Spec, "KeyUsage": k.Usage}
	switch k.Spec {
	case "ML_KEM_1024":
		dk, err := mlkem.NewDecapsulationKey1024(k.Material)
		if err != nil {
			return nil, err
		}
		var p spki
		p.Algorithm.Algorithm = oidMLKEM1024
		ek := dk.EncapsulationKey().Bytes()
		p.PublicKey = asn1.BitString{Bytes: ek, BitLength: 8 * len(ek)}
		der, err := asn1.Marshal(p)
		if err != nil {
			return nil, err
		}
		out["PublicKey"] = der
	case "ECC_NIST_P384":
		priv, err := ecdh.P384().NewPrivateKey(k.Material)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
		if err != nil {
			return nil, err
		}
		out["PublicKey"] = der
		out["KeyAgreementAlgorithms"] = []string{"ECDH"}
	default:
		return nil, fail("UnsupportedOperationException", "%s is a symmetric key; it has no public key", s.arn(k.ID))
	}
	return out, nil
}

type decapsulateIn struct {
	KeyId, EncapsulationAlgorithm string
	SharedSecretCiphertextBlob    []byte
}

func (s *Server) decapsulate(in decapsulateIn) (any, error) {
	if in.EncapsulationAlgorithm != "ML_KEM" {
		return nil, fail("ValidationException", "EncapsulationAlgorithm must be ML_KEM")
	}
	k, err := s.usable(in.KeyId, "ENCAPSULATE_DECAPSULATE")
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(k.Material)
	if err != nil {
		return nil, err
	}
	ss, err := dk.Decapsulate(in.SharedSecretCiphertextBlob) // implicit rejection: wrong ciphertext -> unrelated secret
	if err != nil {
		return nil, fail("ValidationException", "SharedSecretCiphertextBlob: %v", err)
	}
	return map[string]any{"KeyId": s.arn(k.ID), "SharedSecret": ss, "EncapsulationAlgorithm": "ML_KEM", "KeyOrigin": "AWS_KMS"}, nil
}

type deriveIn struct {
	KeyId, KeyAgreementAlgorithm string
	PublicKey                    []byte
}

func (s *Server) derive(in deriveIn) (any, error) {
	if in.KeyAgreementAlgorithm != "ECDH" {
		return nil, fail("ValidationException", "KeyAgreementAlgorithm must be ECDH")
	}
	k, err := s.usable(in.KeyId, "KEY_AGREEMENT")
	if err != nil {
		return nil, err
	}
	pk, err := x509.ParsePKIXPublicKey(in.PublicKey)
	if err != nil {
		return nil, fail("ValidationException", "PublicKey is not a DER SubjectPublicKeyInfo: %v", err)
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return nil, fail("ValidationException", "PublicKey is %T, not an EC key", pk)
	}
	peer, err := ec.ECDH()
	if err != nil || peer.Curve() != ecdh.P384() {
		return nil, fail("ValidationException", "PublicKey is not on the key's curve (ECC_NIST_P384)")
	}
	priv, err := ecdh.P384().NewPrivateKey(k.Material)
	if err != nil {
		return nil, err
	}
	ss, err := priv.ECDH(peer) // raw shared secret, as AWS returns it
	if err != nil {
		return nil, fail("ValidationException", "%v", err)
	}
	return map[string]any{"KeyId": s.arn(k.ID), "SharedSecret": ss, "KeyAgreementAlgorithm": "ECDH", "KeyOrigin": "AWS_KMS"}, nil
}

type genIn struct {
	KeyId             string
	NumberOfBytes     int
	KeySpec           string
	EncryptionContext map[string]string
}

// Ciphertext blob: "KL1" | key id (36) | nonce (12) | AES-256-GCM(plaintext, aad = encryption context).
const blobMagic = "KL1"

func aad(ctx map[string]string) []byte {
	b, _ := json.Marshal(ctx) // encoding/json sorts map keys
	return b
}

func (s *Server) generate(in genIn) (any, error) {
	n := in.NumberOfBytes
	switch {
	case n == 0 && in.KeySpec == "AES_256":
		n = 32
	case n == 0 && in.KeySpec == "AES_128":
		n = 16
	case n < 1 || n > 1024:
		return nil, fail("ValidationException", "NumberOfBytes or KeySpec is required (1-1024 bytes)")
	}
	k, err := s.usable(in.KeyId, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, err
	}
	pt := make([]byte, n)
	rand.Read(pt)
	gcm, err := newGCM(k.Material)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	blob := append([]byte(blobMagic+k.ID), nonce...)
	blob = gcm.Seal(blob, nonce, pt, aad(in.EncryptionContext))
	return map[string]any{"KeyId": s.arn(k.ID), "CiphertextBlob": blob}, nil
}

type decryptIn struct {
	KeyId             string
	CiphertextBlob    []byte
	EncryptionContext map[string]string
}

func (s *Server) decrypt(in decryptIn) (any, error) {
	b := in.CiphertextBlob
	if len(b) < 3+36+12+16 || string(b[:3]) != blobMagic {
		return nil, fail("InvalidCiphertextException", "")
	}
	id := string(b[3:39])
	k, err := s.usable(id, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, fail("InvalidCiphertextException", "")
	}
	if in.KeyId != "" {
		s.mu.Lock()
		want, err := s.lookup(in.KeyId)
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if want.ID != k.ID {
			return nil, fail("IncorrectKeyException", "The key ID in the request does not identify a KMS key that can perform this operation.")
		}
	}
	gcm, err := newGCM(k.Material)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, b[39:51], b[51:], aad(in.EncryptionContext))
	if err != nil {
		return nil, fail("InvalidCiphertextException", "")
	}
	return map[string]any{"KeyId": s.arn(k.ID), "Plaintext": pt, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// StateDir makes sure the state file's directory exists with 0700.
func StateDir(state string) error {
	if state == "" {
		return nil
	}
	return os.MkdirAll(filepath.Dir(state), 0o700)
}
