package hostpattern

import "testing"

func TestMatchAndOverlap(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"*.example.org", "region.example.org", true},
		{"*.example.org", "x.y.example.org", true},
		{"*.example.org", "example.org", false},
		{"*.example.org", "evilexample.org", false},
		{"*.example.org", "example.org.evil.test", false},
		{"example.org", "example.org", true},
	} {
		if got := Match(tc.pattern, tc.host); got != tc.want {
			t.Errorf("Match(%q,%q)=%v", tc.pattern, tc.host, got)
		}
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"*.example.org", "city.example.org", true},
		{"*.example.org", "*.city.example.org", true},
		{"*.example.org", "example.org", false},
		{"*.example.org", "*.other.ru", false},
	} {
		if got := Overlap(tc.a, tc.b); got != tc.want {
			t.Errorf("Overlap(%q,%q)=%v", tc.a, tc.b, got)
		}
	}
	for _, invalid := range []string{"*", "*.ru", "*.*.example.test", "EXAMPLE.test", "*.192.0.2.1", "https://example.test"} {
		if Valid(invalid) {
			t.Errorf("accepted %q", invalid)
		}
	}
}
