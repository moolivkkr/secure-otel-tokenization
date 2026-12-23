package oauthclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// assertionAlg picks (or checks an explicit) JWS algorithm for the signer's public key.
func assertionAlg(s crypto.Signer, want string) (string, error) {
	var allowed []string
	switch pub := s.Public().(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			allowed = []string{"ES256"}
		case elliptic.P384():
			allowed = []string{"ES384"}
		case elliptic.P521():
			allowed = []string{"ES512"}
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return "", errors.New("oauthclient: RSA signer smaller than 2048 bits")
		}
		allowed = []string{"RS256", "PS256"}
	case ed25519.PublicKey:
		allowed = []string{"EdDSA"}
	}
	if len(allowed) == 0 {
		return "", fmt.Errorf("oauthclient: unsupported signer key type %T", s.Public())
	}
	if want == "" {
		return allowed[0], nil
	}
	for _, a := range allowed {
		if a == want {
			return a, nil
		}
	}
	return "", fmt.Errorf("oauthclient: SigningAlg %s does not fit the signer key (allowed %v)", want, allowed)
}

// assertion builds a private_key_jwt client assertion (RFC 7523 §3): iss = sub = client_id, aud, a fresh
// jti, iat and exp. The signature comes from Config.Signer, which may be a hardware key.
func (p *TokenProvider) assertion(aud string) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := p.cfg.Now()
	claims := map[string]any{
		"iss": p.cfg.ClientID, "sub": p.cfg.ClientID, "aud": aud, "jti": hex.EncodeToString(jti),
		"iat": now.Unix(), "exp": now.Add(p.cfg.AssertionLifetime).Unix(),
	}
	hdr := map[string]any{"alg": p.cfg.SigningAlg, "typ": "JWT"}
	if p.cfg.KeyID != "" {
		hdr["kid"] = p.cfg.KeyID
	}
	return signJWT(p.cfg.Signer, p.cfg.SigningAlg, hdr, claims)
}

func signJWT(s crypto.Signer, alg string, hdr, claims map[string]any) (string, error) {
	h, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sig, err := signInput(s, alg, []byte(input))
	if err != nil {
		return "", fmt.Errorf("oauthclient: sign assertion: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signInput(s crypto.Signer, alg string, input []byte) ([]byte, error) {
	if alg == "EdDSA" {
		return s.Sign(rand.Reader, input, crypto.Hash(0))
	}
	var h crypto.Hash
	switch alg {
	case "ES256", "RS256", "PS256":
		h = crypto.SHA256
	case "ES384":
		h = crypto.SHA384
	case "ES512":
		h = crypto.SHA512
	default:
		return nil, fmt.Errorf("unsupported alg %s", alg)
	}
	d := h.New()
	d.Write(input)
	digest := d.Sum(nil)
	switch alg {
	case "PS256":
		return s.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
	case "RS256":
		return s.Sign(rand.Reader, digest, h)
	}
	der, err := s.Sign(rand.Reader, digest, h)
	if err != nil {
		return nil, err
	}
	// crypto.Signer returns ASN.1 DER for ECDSA; JWS wants fixed-size r||s (RFC 7518 §3.4).
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
		return nil, errors.New("malformed ECDSA signature")
	}
	size := (s.Public().(*ecdsa.PublicKey).Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	rs.R.FillBytes(out[:size])
	rs.S.FillBytes(out[size:])
	return out, nil
}
