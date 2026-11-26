package main

import (
	"os"
	"syscall"
)

// writeApprovalProposal creates a reviewed-bytes candidate exactly once. It
// refuses to touch a file that already exists and never follows symlinks.
func writeApprovalProposal(path string, b []byte) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0444)
	if err != nil {
		return ErrIdentityUnavailable
	}
	f := os.NewFile(uintptr(fd), "identity-approval-proposal")
	written, writeErr := f.Write(b)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil || written != len(b) {
		_ = os.Remove(path) // only our own incomplete file; never a pre-existing one
		return ErrIdentityUnavailable
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(b)) {
		_ = os.Remove(path)
		return ErrIdentityUnavailable
	}
	return nil
}
