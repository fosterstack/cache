//go:build unix

package main

import (
	"os"
	"syscall"
)

// O_NONBLOCK: opening a FIFO with no writer would block before the bind, deaf to SIGTERM.
func openTLSFileNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
