package athenz

import (
	"context"
	"fmt"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/jwks"
)

// ErrUnknownKID means no trusted key matches the token's kid, even after a
// (rate-limited) refresh. It is jwks.ErrUnknownKID, so errors.Is works with either.
var ErrUnknownKID = jwks.ErrUnknownKID

// keyCache adapts jwks.Cache, prefixing errors with "athenz:".
type keyCache struct{ c *jwks.Cache }

func (k *keyCache) key(ctx context.Context, uri, kid string) (jose.JSONWebKey, error) {
	key, err := k.c.Key(ctx, uri, kid)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("athenz: %w", err)
	}
	return key, nil
}
