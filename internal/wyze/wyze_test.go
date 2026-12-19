package wyze

import (
	"net/url"
	"testing"
)

func TestWakeDisabled(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"wyze://GW_BE1_X?mac=AAA&proto=gwell", false},
		{"wyze://GW_BE1_X?mac=AAA&proto=gwell&wake=1", false},
		{"wyze://GW_BE1_X?mac=AAA&wake=0", true},
		{"wyze://GW_BE1_X?mac=AAA&wake=NO", true},
		{"wyze://GW_BE1_X?mac=AAA&wake=False", true},
		{"wyze://GW_BE1_X?mac=AAA&wake=off", true},
		{"wyze://GW_BE1_X?mac=AAA&wake=", false},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.raw, err)
		}
		if got := wakeDisabled(u.Query()); got != tc.want {
			t.Errorf("wakeDisabled(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
