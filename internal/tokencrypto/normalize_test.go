package tokencrypto

import "testing"

func TestNormalizeIdentity(t *testing.T) {
	for _, c := range []struct{ class, in, want string }{
		{"username", "alice", "alice"},
		{"username", `CORP\Alice`, "alice"},
		{"username", "alice@corp.example.com", "alice"},
		{"username", `CORP\Alice@corp.example.com`, "alice"},
		{"username", `a\b\Carol`, "carol"},
		{"username", "JOSÉ", "josé"},
		{"username", `CORP\`, `corp\`},
		{"username", "@Handle", "@handle"},
		{"sid", "s-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001"},
		{"person_name", "  Alice \t JOHNSON ", "alice johnson"},
		{"customer_id", "Cust-1", "Cust-1"},
		{"address", "1 Main St", "1 Main St"},
		{"card_expiry", "12/29", "12/29"},
		{"email", "A@Example.com", "a@example.com"},
	} {
		if got := Normalize(c.class, c.in); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.class, c.in, got, c.want)
		}
	}
}
