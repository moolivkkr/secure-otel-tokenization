package instance

import (
	"context"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// KeyFunc returns the verification key for a JWS key id (e.g. jwks.Cache.Key bound to one URI).
type KeyFunc func(ctx context.Context, kid string) (jose.JSONWebKey, error)

// VerifyJWS verifies a compact JWS with exactly one signature, an allowed algorithm and a kid known to keys,
// and returns its payload. Claims are the caller's to check.
func VerifyJWS(ctx context.Context, compact string, algs []jose.SignatureAlgorithm, keys KeyFunc) ([]byte, error) {
	if compact == "" || len(compact) > 64<<10 {
		return nil, Reject(ReasonMalformed, "token empty or too large")
	}
	jws, err := jose.ParseSignedCompact(compact, algs)
	if err != nil {
		return nil, Reject(ReasonMalformed, "jws: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, Reject(ReasonMalformed, "exactly one signature required")
	}
	kid := jws.Signatures[0].Header.KeyID
	if kid == "" {
		return nil, Reject(ReasonMalformed, "token has no kid")
	}
	k, err := keys(ctx, kid)
	if err != nil {
		return nil, Reject(ReasonUnavailable, "key %q: %v", kid, err)
	}
	if k.Algorithm != "" && k.Algorithm != jws.Signatures[0].Header.Algorithm {
		return nil, Reject(ReasonSignature, "key %q is for %s", kid, k.Algorithm)
	}
	payload, err := jws.Verify(k.Key)
	if err != nil {
		return nil, Reject(ReasonSignature, "signature does not verify")
	}
	return payload, nil
}

// Audience is a JWT aud claim (a string or an array of strings).
type Audience []string

// UnmarshalJSON accepts both forms.
func (a *Audience) UnmarshalJSON(b []byte) error {
	var s string
	if err := jsonUnmarshal(b, &s); err == nil {
		*a = Audience{s}
		return nil
	}
	var l []string
	if err := jsonUnmarshal(b, &l); err != nil {
		return fmt.Errorf("aud: %w", err)
	}
	*a = l
	return nil
}

// Contains reports whether aud includes s.
func (a Audience) Contains(s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}
