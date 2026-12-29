//go:build pfarmtest

// The end-to-end tests build with this tag to download from a local server. It
// is a build tag, not an environment variable read by the shipped binary, so
// that nothing can replace the pins in normal use. Without a URL the download
// goes to a closed local port: a test never reaches GitHub.

package main

import (
	"cmp"
	"os"
	"strconv"

	"github.com/lang315/proxy-farm/cli/internal/daemon"
	"github.com/lang315/proxy-farm/cli/internal/singbox"
)

func release() singbox.Release {
	return singbox.Release{
		URL:           cmp.Or(os.Getenv("PFARM_TEST_RELEASE_URL"), "http://127.0.0.1:1/"),
		ArchiveSHA256: os.Getenv("PFARM_TEST_ARCHIVE_SHA256"),
		BinarySHA256:  os.Getenv("PFARM_TEST_BINARY_SHA256"),
	}
}

// options points serve at the fakes. Without a URL they are out of reach: a test
// never contacts HMA, NordVPN or a public service. The Exit IP service has a name that
// only the fake sing-box can resolve, so a lookup beside the proxy fails.
func options() daemon.Options {
	number := func(name string) int {
		n, _ := strconv.Atoi(os.Getenv(name)) // 0 keeps the real value
		return n
	}
	exitIP := cmp.Or(os.Getenv("PFARM_TEST_EXIT_IP_URL"), "http://exit-ip.invalid")
	return daemon.Options{
		HMAURL:         cmp.Or(os.Getenv("PFARM_TEST_HMA_URL"), "http://127.0.0.1:1"),
		NordVPNURL:     cmp.Or(os.Getenv("PFARM_TEST_NORDVPN_URL"), "http://127.0.0.1:1"),
		ExitIPServices: []string{exitIP + "/first", exitIP + "/second", exitIP + "/third"},
		FirstPort:      number("PFARM_TEST_FIRST_PORT"),
		Speed:          number("PFARM_TEST_SPEED"),
	}
}
