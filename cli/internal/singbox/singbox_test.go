package singbox

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCheckVersionOutput(t *testing.T) {
	real, err := os.ReadFile("../../cmd/pfarm/testdata/fakesingbox/version.txt")
	if err != nil {
		t.Fatal(err)
	}
	good := string(real)
	if err := checkOutput(good); err != nil {
		t.Error(err)
	}
	for _, c := range []struct{ old, new, want string }{
		{"version 1.14.2", "version 1.14.20", "1.14.20"},
		{"version 1.14.2", "version 1.14.2-beta.1", "1.14.2-beta.1"},
		{"with_gvisor,", "", "with_gvisor"},
		{"with_wireguard,", "", "with_wireguard"},
		{"with_openvpn,", "", "with_openvpn"},
		{"Tags:", "Labels:", "with_gvisor"},
		{good, "", "unknown"},
	} {
		if err := checkOutput(strings.Replace(good, c.old, c.new, 1)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q -> %q: %v", c.old, c.new, err)
		}
	}
}

func TestPins(t *testing.T) {
	for _, p := range []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"} {
		goos, goarch, _ := strings.Cut(p, "-")
		r := Pinned(goos, goarch)
		if want := "https://github.com/SagerNet/sing-box/releases/download/v1.14.2/sing-box-1.14.2-" + p + ".tar.gz"; r.URL != want {
			t.Errorf("%s: URL %q", p, r.URL)
		}
		if len(r.ArchiveSHA256) != 64 || len(r.BinarySHA256) != 64 {
			t.Errorf("%s: pins %q %q", p, r.ArchiveSHA256, r.BinarySHA256)
		}
	}
}

// The desktop app pins the same darwin files; the two must not drift apart.
func TestDarwinPinsMatchTheApp(t *testing.T) {
	data, err := os.ReadFile("../../../app/scripts/singbox.pins.json")
	if err != nil {
		t.Skip(err)
	}
	var app struct {
		Version string
		Assets  map[string]struct{ URL, SHA256, BinarySHA256 string }
	}
	if err := json.Unmarshal(data, &app); err != nil {
		t.Fatal(err)
	}
	if app.Version != Version {
		t.Skipf("the app moved to %s", app.Version)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		a := app.Assets["darwin-"+arch]
		if got := Pinned("darwin", arch); got != (Release{a.URL, a.SHA256, a.BinarySHA256}) {
			t.Errorf("darwin-%s: %+v, app has %+v", arch, got, a)
		}
	}
}
