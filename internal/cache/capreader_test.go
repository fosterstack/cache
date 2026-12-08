package cache

import (
	"errors"
	"strings"
	"testing"
)

// capReader passes bytes through up to the limit and fails with ErrEntryTooLarge on the read
// that takes the total past it, so a mis-declared upload is stopped at the cap.
func TestCapReaderStopsPastLimit(t *testing.T) {
	cr := &capReader{r: strings.NewReader("0123456789"), limit: 6}
	buf := make([]byte, 4)

	n, err := cr.Read(buf)
	if n != 4 || err != nil {
		t.Fatalf("first read = %d, %v; want 4, nil (under the limit)", n, err)
	}
	n, err = cr.Read(buf) // total 8 > 6
	if n != 4 || !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("second read = %d, %v; want 4, ErrEntryTooLarge (over the limit)", n, err)
	}
}

func TestCapReaderAtLimitIsAllowed(t *testing.T) {
	cr := &capReader{r: strings.NewReader("abcd"), limit: 4}
	buf := make([]byte, 8)
	n, err := cr.Read(buf)
	if n != 4 || err != nil {
		t.Fatalf("read = %d, %v; want 4, nil (exactly the limit is not too large)", n, err)
	}
}
