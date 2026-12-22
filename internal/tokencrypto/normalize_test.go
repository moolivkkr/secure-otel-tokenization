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
		{"hostname", "WEB01.Corp.Example.com.", "web01.corp.example.com"},
		{"hostname", ".", "."},
		{"ip", "10.0.0.1", "10.0.0.1"},
		{"ip", "::ffff:10.0.0.1", "10.0.0.1"},
		{"ip", "2001:DB8:0:0::1", "2001:db8::1"},
		{"ip", "FE80::1%Eth0", "fe80::1%Eth0"},
		{"ip", "Not-An-IP", "not-an-ip"},
		{"device_id", "0aae-3474", "0AAE-3474"},
	} {
		if got := Normalize(c.class, c.in); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.class, c.in, got, c.want)
		}
	}
}
