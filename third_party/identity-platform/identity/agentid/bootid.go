package agentid

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// BootID returns an identifier that is stable for the lifetime of one OS boot and changes on reboot:
// Linux /proc/sys/kernel/random/boot_id (in a container it is the node's), macOS kern.boottime.
func BootID() (string, error) { return systemBootID() }

// InstanceSuffix derives the instance id suffix from a boot id: 16 hex characters of SHA-256(bootID), so
// the raw boot id is not published in certificates and the suffix fits one DNS label.
func InstanceSuffix(bootID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(bootID)))
	return hex.EncodeToString(sum[:8])
}

var deviceIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// DeviceID returns the device id of a device certificate: the <id> of its single
// spiffe://<trust-domain>/device/<id> URI SAN (the identity the instance provider attests).
func DeviceID(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", errors.New("agentid: no device certificate")
	}
	var ids []string
	for _, u := range leaf.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		id, ok := strings.CutPrefix(u.Path, "/device/")
		if !ok || !deviceIDRe.MatchString(id) {
			return "", fmt.Errorf("agentid: device certificate SPIFFE ID %q is not spiffe://<td>/device/<id>", u)
		}
		ids = append(ids, id)
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("agentid: device certificate must carry exactly one SPIFFE URI SAN (has %d)", len(ids))
	}
	return ids[0], nil
}

var instanceSuffixRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$`)

// instanceBound mirrors attestor.InstanceBoundToDevice (the provider's rule) so a bad instance id fails
// at startup rather than at every registration.
func instanceBound(instanceID, deviceID string) bool {
	suffix, ok := strings.CutPrefix(instanceID, deviceID+"-")
	return ok && instanceSuffixRe.MatchString(suffix)
}
