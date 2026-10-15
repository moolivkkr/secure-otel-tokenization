package patternengine

import (
	"fmt"
	"math"
)

// validator confirms a regex match before it is redacted, cutting false positives that a regex
// alone cannot (check digits, randomness).
type validator func(match string) bool

func newValidator(name string, minEntropy float64) (validator, error) {
	switch name {
	case "":
		if minEntropy > 0 {
			return nil, fmt.Errorf("min_entropy requires validator: entropy")
		}
		return nil, nil
	case "luhn":
		return luhnValid, nil
	case "card":
		return cardValid, nil
	case "iban":
		return ibanValid, nil
	case "us_ssn":
		return ssnValid, nil
	case "entropy":
		if minEntropy <= 0 || minEntropy > 8 {
			return nil, fmt.Errorf("validator entropy needs 0 < min_entropy <= 8, got %v", minEntropy)
		}
		return func(m string) bool { return shannonEntropy(m) >= minEntropy }, nil
	}
	return nil, fmt.Errorf("unknown validator %q", name)
}

func digitsOf(s string, buf []byte) []byte {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '0' && c <= '9' {
			buf = append(buf, c-'0')
		}
	}
	return buf
}

func luhnDigits(d []byte) bool {
	sum := 0
	for i := len(d) - 1; i >= 0; i-- {
		v := int(d[i])
		if (len(d)-1-i)%2 == 1 {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

func luhnValid(s string) bool {
	var buf [32]byte
	d := digitsOf(s, buf[:0])
	return len(d) >= 2 && luhnDigits(d)
}

// cardValid: payment card number = Luhn + length 13..19 + a known issuer prefix. The prefix check
// rejects most Luhn-valid numeric noise (epoch timestamps, order ids).
func cardValid(s string) bool {
	var buf [32]byte
	d := digitsOf(s, buf[:0])
	if len(d) < 13 || len(d) > 19 || !luhnDigits(d) {
		return false
	}
	p2 := int(d[0])*10 + int(d[1])
	p4 := p2*100 + int(d[2])*10 + int(d[3])
	switch {
	case d[0] == 4: // Visa
		return true
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return len(d) == 16
	case p2 == 34 || p2 == 37: // Amex
		return len(d) == 15
	case p4 == 6011 || p2 == 65 || (p4 >= 6440 && p4 <= 6499): // Discover
		return true
	case p4 >= 3528 && p4 <= 3589: // JCB
		return true
	case p2 == 36 || p2 == 38 || p2 == 39 || (p4 >= 3000 && p4 <= 3059): // Diners
		return true
	case p2 == 62: // UnionPay
		return true
	}
	return false
}

// ibanValid applies the ISO 13616 mod-97 check.
func ibanValid(s string) bool {
	var buf [40]byte
	b := buf[:0]
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ' ' {
			if len(b) == cap(b) {
				return false
			}
			b = append(b, c)
		}
	}
	if len(b) < 15 || len(b) > 34 {
		return false
	}
	rem := 0
	for i := range b {
		c := b[(i+4)%len(b)] // move the first four characters to the end
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// ssnValid rejects SSNs the SSA never issues: area 000, 666 or 9xx, group 00, serial 0000.
func ssnValid(s string) bool {
	var buf [16]byte
	d := digitsOf(s, buf[:0])
	if len(d) != 9 {
		return false
	}
	area := int(d[0])*100 + int(d[1])*10 + int(d[2])
	group := int(d[3])*10 + int(d[4])
	serial := int(d[5])*1000 + int(d[6])*100 + int(d[7])*10 + int(d[8])
	return area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

// shannonEntropy returns bits per byte.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}
