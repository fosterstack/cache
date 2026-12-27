//go:build !unix

package main

import "os"

// openTLSFileNoWait is a plain open where there are no FIFOs to wait on.
func openTLSFileNoWait(path string) (*os.File, error) {
	return os.Open(path)
}
