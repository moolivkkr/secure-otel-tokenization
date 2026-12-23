package attestor

import (
	"net/http"

	"github.com/vertix/identity-platform/identity/revocation"
)

// ErrRevoked means the certificate is revoked.
var ErrRevoked = revocation.ErrRevoked

// RevocationChecker checks one certificate against its issuer. It returns
// nil only for a positive "good" answer; any inability to decide is an error.
type RevocationChecker = revocation.Checker

// HTTPRevocationChecker uses the OCSP responders and CRL distribution
// points named in the certificate (OCSP first, CRL as fallback). A
// certificate that names neither cannot be checked and is rejected.
//
// OCSP answers are cached until min(nextUpdate, 5m) and CRLs are re-fetched
// every 5m (see package revocation), so a device revocation at the CLM takes
// effect within about five minutes.
type HTTPRevocationChecker = revocation.HTTPChecker

// NewHTTPRevocationChecker builds a checker with the default cache bounds; client may be nil.
func NewHTTPRevocationChecker(client *http.Client) *HTTPRevocationChecker {
	return revocation.NewHTTPChecker(revocation.Options{Client: client})
}
