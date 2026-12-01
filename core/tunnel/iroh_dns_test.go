package tunnel

import "testing"

func TestIrohResolver(t *testing.T) {
	mixed := []string{"[2001:db8::1]:53", "[2001:db8::2]:53", "192.0.2.1:53", "192.0.2.2:53"}
	for _, c := range []struct {
		name string
		dns  []string
		ipv6 bool
		want string
	}{
		{"IPv4 first", mixed, true, "192.0.2.1"},
		{"no IPv6 route", mixed, false, "192.0.2.1"},
		{"IPv6 only with a route", mixed[:2], true, "2001:db8::1"},
		{"IPv6 only without a route", mixed[:2], false, ""},
		{"none", nil, true, ""},
	} {
		if got := irohResolver(c.dns, c.ipv6); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestIrohKeepalive(t *testing.T) {
	for goos, want := range map[string]string{"linux": "3", "darwin": "3", "windows": "3", "android": "5"} {
		if got := irohKeepalive(goos); got != want {
			t.Errorf("%s: got %q, want %q", goos, got, want)
		}
	}
}
