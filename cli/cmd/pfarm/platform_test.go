package main

import (
	"strings"
	"testing"
)

func TestCheckPlatform(t *testing.T) {
	for _, p := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}} {
		if err := checkPlatform(p[0], p[1]); err != nil {
			t.Error(err)
		}
	}
	for _, p := range [][2]string{{"windows", "amd64"}, {"linux", "386"}, {"freebsd", "arm64"}} {
		if err := checkPlatform(p[0], p[1]); err == nil || !strings.Contains(err.Error(), p[0]+"/"+p[1]) {
			t.Errorf("%v: %v", p, err)
		}
	}
}
