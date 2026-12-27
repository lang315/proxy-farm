//go:build !linux && !darwin

package engine

import "errors"

// Unsupported systems only have to build; see the platform check.
func startTime(int) (string, error) { return "", errors.ErrUnsupported }
func exePath(int) (string, error)   { return "", errors.ErrUnsupported }
