// Package tokencrypto implements the two-way PII tokens (D-002/D-003 drafts):
//
//		tok:<class>:v<version>:<index>.<dek-id>.<ciphertext>~
//
//	  - ciphertext: AES-256-GCM under a per-machine data key (DEK), random nonce. The additional
//	    data is everything before the ciphertext, so class, version, index and DEK id are
//	    tamper-evident.
//	  - DEK: random, in memory only, rotated; wrapped with HPKE to the class's reveal public key
//	    and registered with the detokenization service. Agents can tokenize but cannot reveal
//	    another machine's tokens; only the reveal private key holder can unwrap.
//	  - "~" terminates the token. It is outside the base64url alphabet, so text that directly
//	    follows a token ("-", "_", letters) is never read as part of it.
//	  - index: truncated HMAC-SHA256 of the normalized value under the class's index key, so equal
//	    values give equal indexes fleet-wide (pivoting without reveal). Empty when no index key.
package tokencrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	Prefix      = "tok:"
	Terminator  = "~"
	indexBytes  = 16
	dekIDBytes  = 12
	nonceBytes  = 12
	dekKeyBytes = 32
)

var b64 = base64.RawURLEncoding

// TokenRegexp matches a token anywhere in text. Processors pass it to the engine as a protected
// pattern so existing tokens are never re-tokenized or masked.
var TokenRegexp = regexp.MustCompile(`tok:[a-z0-9_-]{1,32}:v[0-9]{1,6}:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{38,}~`)

// Parsed is a decoded token.
type Parsed struct {
	Class      string
	Version    int
	Index      string // base64url; empty if the producer had no index key
	DEKID      string
	ciphertext []byte // nonce || GCM ciphertext
	aad        string
}

var errMalformed = errors.New("malformed token")

// Parse decodes a token without decrypting it.
func Parse(tok string) (*Parsed, error) {
	if !strings.HasPrefix(tok, Prefix) || !strings.HasSuffix(tok, Terminator) {
		return nil, errMalformed
	}
	head, ct, ok := cutLast(tok[:len(tok)-len(Terminator)], '.')
	if !ok {
		return nil, errMalformed
	}
	parts := strings.SplitN(head[len(Prefix):], ":", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[1], "v") {
		return nil, errMalformed
	}
	ver, err := strconv.Atoi(parts[1][1:])
	if err != nil || ver < 0 {
		return nil, errMalformed
	}
	index, dekID, ok := strings.Cut(parts[2], ".")
	if !ok || len(dekID) != b64.EncodedLen(dekIDBytes) {
		return nil, errMalformed
	}
	raw, err := b64.DecodeString(ct)
	if err != nil || len(raw) < nonceBytes+16 {
		return nil, errMalformed
	}
	return &Parsed{Class: parts[0], Version: ver, Index: index, DEKID: dekID, ciphertext: raw, aad: head}, nil
}

func cutLast(s string, sep byte) (before, after string, ok bool) {
	if i := strings.LastIndexByte(s, sep); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

func header(class string, version int, index, dekID string) string {
	return Prefix + class + ":v" + strconv.Itoa(version) + ":" + index + "." + dekID
}

// Index computes the deterministic index of value for class under key. It is exported so a
// privileged search function can find tokens for a known value.
func Index(key []byte, class, value string) string {
	if len(key) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(class))
	m.Write([]byte{0})
	m.Write([]byte(Normalize(class, value)))
	return b64.EncodeToString(m.Sum(nil)[:indexBytes])
}

// Normalize maps equivalent spellings of a value to one form so their indexes match
// ("4111 1111 1111 1111" and "4111-1111-1111-1111"). The ciphertext keeps the original.
func Normalize(class, v string) string {
	switch class {
	case "card", "ssn", "phone":
		return strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, v)
	case "iban":
		return strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return unicode.ToUpper(r)
		}, v)
	case "email":
		return strings.ToLower(v)
	case "username": // CORP\alice, alice@corp.example.com and Alice are one person
		u := v[strings.LastIndexByte(v, '\\')+1:]
		u, _, _ = strings.Cut(u, "@")
		if u == "" { // "CORP\" or "@x": keep such values apart rather than share one index
			u = v
		}
		return strings.ToLower(u)
	case "sid":
		return strings.ToUpper(v)
	case "person_name":
		return strings.ToLower(strings.Join(strings.Fields(v), " "))
	case "hostname":
		if h := strings.TrimRight(v, "."); h != "" {
			v = h
		}
		return strings.ToLower(v)
	case "ip": // one form per address: 2001:DB8::1 and 2001:db8:0:0::1, 10.0.0.1 and ::ffff:10.0.0.1
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().String()
		}
		return strings.ToLower(v)
	case "device_id":
		return strings.ToUpper(v)
	}
	return v
}

func dekInfo(class string, version int, dekID string) []byte {
	return []byte(fmt.Sprintf("otel-tok-dek|%s|v%d|%s", class, version, dekID))
}
