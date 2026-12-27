// Command fakesingbox stands in for sing-box in the end-to-end tests.
package main

import (
	_ "embed"
	"fmt"
	"os"
)

// Real output of sing-box 1.14.2.
//
//go:embed version.txt
var version string

func main() {
	command := ""
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	switch command {
	case "version":
		if v := os.Getenv("FAKE_SINGBOX_VERSION"); v != "" {
			version = v
		}
		fmt.Print(version)
	case "run":
		run()
	default:
		fmt.Fprintf(os.Stderr, "fakesingbox: unknown command %q\n", command)
		os.Exit(2)
	}
}
