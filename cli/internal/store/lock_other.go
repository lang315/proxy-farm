//go:build !unix

package store

import (
	"errors"
	"io"
	"io/fs"
)

// Lock exists so that unsupported systems build and get the plain error of the
// platform check instead of a compile failure.
func Lock(string) (io.Closer, error) { return nil, errors.ErrUnsupported }

func owned(fs.FileInfo) bool { return false }
