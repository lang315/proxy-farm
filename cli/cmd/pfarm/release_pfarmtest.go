//go:build pfarmtest

// The end-to-end tests build with this tag to download from a local server. It
// is a build tag, not an environment variable read by the shipped binary, so
// that nothing can replace the pins in normal use. Without a URL the download
// goes to a closed local port: a test never reaches GitHub.

package main

import (
	"cmp"
	"os"

	"github.com/lang315/proxy-farm/cli/internal/singbox"
)

func release() singbox.Release {
	return singbox.Release{
		URL:           cmp.Or(os.Getenv("PFARM_TEST_RELEASE_URL"), "http://127.0.0.1:1/"),
		ArchiveSHA256: os.Getenv("PFARM_TEST_ARCHIVE_SHA256"),
		BinarySHA256:  os.Getenv("PFARM_TEST_BINARY_SHA256"),
	}
}

// hmaURL is the fake HMA backend. It defaults to a closed local port: a test
// never reaches HMA.
func hmaURL() string { return cmp.Or(os.Getenv("PFARM_TEST_HMA_URL"), "http://127.0.0.1:1") }
