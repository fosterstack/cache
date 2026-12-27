package blobstore

import (
	"strings"
	"testing"
)

const segmentChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"

func TestSegmentOK(t *testing.T) {
	cases := map[string]bool{
		"": false, "a": true, ".": true, "..": true, "a-b_c.D9": true, "+tmp": false,
		"a b": false, "a/b": false, "a\n": false, "\na": false, "a\x00": false,
		"é": false, "日本": false, "aéb": false,
		strings.Repeat("a", 254): true, strings.Repeat("a", 255): true,
		strings.Repeat("a", 256): false, strings.Repeat("a", 257): false,
		strings.Repeat("a", 253) + "\n": false, strings.Repeat("a", 254) + "\n": false,
	}
	for b := range 256 {
		one := string([]byte{byte(b)})
		allowed := strings.IndexByte(segmentChars, byte(b)) >= 0
		cases[one], cases["a"+one], cases[one+"a"] = allowed, allowed, allowed
	}
	for seg, want := range cases {
		if got := segmentOK(seg); got != want {
			t.Errorf("segmentOK(%q) = %v, want %v", seg, got, want)
		}
	}
}
