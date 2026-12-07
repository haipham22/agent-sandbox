package ui

import "testing"

func TestFmtBytesUnits(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{512, "512 B"},
		{2355, "2.3 KB"},
		{3 << 20, "3.0 MB"},
		{3 << 30, "3.0 GB"},
	}
	for _, c := range cases {
		if got := fmtBytes(c.in); got != c.want {
			t.Errorf("fmtBytes(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}
