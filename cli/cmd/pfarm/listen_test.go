package main_test

// Who can reach the proxies: serve --listen and export --host.

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/lang315/proxy-farm/cli/internal/engine"
)

// connect asks the HTTP proxy at address for a page of this machine and returns
// the status line.
func connect(t *testing.T, address string, user *url.Userinfo) string {
	t.Helper()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") }))
	defer page.Close()
	proxy := &url.URL{Scheme: "http", User: user, Host: address}
	client := &http.Client{Timeout: patience, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	res, err := client.Get(page.URL)
	if err != nil {
		t.Fatalf("through %s as %v: %v", address, user, err)
	}
	defer res.Body.Close()
	return res.Status
}

// This is the only test that opens listeners other machines could reach, for
// about a second.
func TestListenOnEveryAddress(t *testing.T) {
	t.Parallel()
	f := newFarm(t)
	if log := f.serve.stderr.String(); strings.Contains(log, "warning") {
		t.Errorf("warning with the default address:\n%s", log)
	}
	f.serve.stop(t, syscall.SIGTERM)
	f.args = []string{"--listen", "0.0.0.0"}
	f.start(t)
	if log := f.serve.stderr.String(); strings.Count(log, "warning:") != 1 || !strings.Contains(log, "unencrypted") || !strings.Contains(log, "firewall") || !strings.Contains(log, "SSH tunnel") {
		t.Errorf("log = %s", log)
	}
	if r := pfarm(t, f.dir, "add", "us-ny-new-york"); r.code != 0 {
		t.Fatalf("add = %+v\n%s", r, f.serve.stderr.String())
	}
	password, _ := readJSON(t, filepath.Join(f.dir, "secrets.json"))["proxyPassword"].(string)
	port := strconv.Itoa(f.first)

	// Other machines come in through an interface address. The macOS firewall
	// drops connections to such an address for a freshly built program, so there
	// the proxy of the same 0.0.0.0 listener is asked on loopback only.
	host := "127.0.0.1" // what export falls back to without an interface
	through := []string{host}
	if all := engine.Addresses(); len(all) > 0 {
		host = all[0]
		if runtime.GOOS != "darwin" {
			through = append(through, host)
		}
	}
	for _, address := range through {
		proxy := net.JoinHostPort(address, port)
		if got := connect(t, proxy, url.UserPassword("pfarm", password)); got != "200 OK" {
			t.Errorf("%s with the password: %s", proxy, got)
		}
		for _, user := range []*url.Userinfo{nil, url.UserPassword("pfarm", "wrong")} {
			if got := connect(t, proxy, user); !strings.HasPrefix(got, "407") {
				t.Errorf("%s as %v: %s", proxy, user, got)
			}
		}
	}

	// The control API and the command socket stay local.
	control := f.runs(t)[0].Control
	controlHost, controlPort, _ := net.SplitHostPort(control)
	if controlHost != "127.0.0.1" {
		t.Errorf("control API at %s", control)
	}
	if host != "127.0.0.1" {
		if c, err := net.Dial("tcp", net.JoinHostPort(host, controlPort)); err == nil {
			c.Close()
			t.Error("the control API answers on an interface address")
		}
	}
	if info, err := os.Stat(filepath.Join(f.dir, "pfarm.sock")); err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o600 {
		t.Errorf("command socket: %v, %v", info, err)
	}

	// export prints an address of this machine, or the one asked for.
	for _, c := range []struct {
		args []string
		host string
	}{
		{[]string{"export"}, host},
		{[]string{"export", "--host", "proxy.example.com"}, "proxy.example.com"},
		{[]string{"export", "--host", "2001:db8::7"}, "[2001:db8::7]"},
	} {
		want := "socks5://pfarm:" + password + "@" + c.host + ":" + port + "\n"
		if r := pfarm(t, f.dir, c.args...); r.code != 0 || r.stdout != want {
			t.Errorf("%v = %+v, want %q", c.args, r, want)
		}
	}
	if r := pfarm(t, f.dir, "export", "--json", "--host", "198.51.100.7"); r.code != 0 || !strings.Contains(r.stdout, "@198.51.100.7:"+port) {
		t.Errorf("export --json = %+v", r)
	}
	for _, bad := range []string{"example.com:8080", "http://example.com", "a b", "u@example.com"} {
		if r := pfarm(t, f.dir, "export", "--host", bad); r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, "--host") {
			t.Errorf("--host %q = %+v", bad, r)
		}
	}
}

func TestListenRefused(t *testing.T) {
	t.Parallel()
	dir := stateDir(t)
	for _, address := range []string{"", "localhost", "example.com", "rubbish", "127.0.0.2", "192.168.1.10", "0.0.0.0:8080", "::", "::1"} {
		// Without --sing-box: a serve that got further would try to download.
		r := finish(t, command(dir, "serve", "--listen="+address))
		if r.code != 1 || !strings.Contains(r.stderr, "cannot listen on") || !strings.Contains(r.stderr, "0.0.0.0") {
			t.Errorf("--listen %q = %+v", address, r)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the state directory was touched: %v", err)
	}
}
