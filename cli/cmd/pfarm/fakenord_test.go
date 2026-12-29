package main_test

// The fake NordVPN backend, and signing in to it beside HMA.

import (
	"encoding/base64"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

var (
	nordToken = strings.Repeat("ab", 32)
	nordKey   = "kNWOz8Z0Ft2V0vHn8bU1Hc0w2m9yBq7Ri3sXkQe1hGc="
)

type fakeNord struct {
	url string

	mu     sync.Mutex
	calls  []string
	status int    // of the credentials; 0 for a good answer
	vpnEnd string // of the vpn service
	down   bool   // of the Server list
}

// The desktop app's recorded Server list.
const nordServers = "../../internal/nordvpn/testdata/servers.json"

func newFakeNord(t *testing.T) *fakeNord {
	t.Helper()
	list, err := os.ReadFile(nordServers)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNord{vpnEnd: "2100-01-01 00:00:00"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.URL.Path)
		switch r.URL.Path {
		case "/v1/users/services/credentials":
			if f.status != 0 {
				w.WriteHeader(f.status)
				// What an echoing service would send must not reach the user.
				io.WriteString(w, r.Header.Get("Authorization"))
				return
			}
			reply(w, object{"nordlynx_private_key": nordKey})
		case "/v1/users/services":
			reply(w, []object{{"service": object{"identifier": "vpn"}, "expires_at": f.vpnEnd}})
		case "/v1/servers":
			if r.Header.Get("Authorization") != "" {
				t.Error("the public list was asked for with a credential")
			}
			if f.down {
				w.WriteHeader(503)
				return
			}
			w.Write(list)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	f.url = server.URL
	return f
}

func (f *fakeNord) set(status int, vpnEnd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.vpnEnd = status, vpnEnd
}

func (f *fakeNord) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeNord) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func loginNord(t *testing.T, dir, input string) result {
	t.Helper()
	cmd := command(dir, "login", "nordvpn")
	cmd.Stdin = strings.NewReader(input + "\n")
	return finish(t, cmd)
}

// filesWith returns the files of the state directory that hold one of the texts.
func filesWith(t *testing.T, dir string, texts ...string) (found []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(string(data), s) }) {
			found = append(found, d.Name())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestNordSignIn(t *testing.T) {
	t.Parallel()
	dir, nord := stateDir(t), newFakeNord(t)
	cmd := command(dir, "serve")
	cmd.Env = append(cmd.Env, "PFARM_TEST_NORDVPN_URL="+nord.url)
	serve := startServe(t, cmd)
	basic := base64.StdEncoding.EncodeToString([]byte("token:" + nordToken))
	var said strings.Builder // to the user
	try := func(input, want string) {
		t.Helper()
		r := loginNord(t, dir, input)
		said.WriteString(r.stdout + r.stderr)
		if want != "" {
			wantFailure(t, r, want)
		} else if r.code != 0 || r.stdout != "Signed in to NordVPN.\n" {
			t.Fatalf("login = %+v", r)
		}
	}

	wrong := nordToken[:63]
	try(wrong, "neither a Nord access token")
	if strings.Contains(said.String(), wrong) {
		t.Errorf("the input was repeated: %s", said.String())
	}
	try("", "no Nord access token or NordLynx private key given")
	nord.set(401, "")
	try(nordToken, "rejected the access token")
	nord.set(503, "")
	try(nordToken, "cannot reach NordVPN")
	nord.set(0, "2000-01-01 00:00:00")
	try(nordToken, "has ended")
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); !os.IsNotExist(err) {
		t.Errorf("secrets after failed logins: %v", err)
	}
	wantFailure(t, pfarm(t, dir, "locations"), "not signed in; run: pfarm login hma, or: pfarm login nordvpn")

	nord.take()
	nord.set(0, "2100-01-01 00:00:00")
	try(nordToken, "")
	if calls := nord.take(); !slices.Equal(calls, []string{"/v1/users/services/credentials", "/v1/users/services"}) {
		t.Errorf("calls = %v", calls)
	}
	secrets := readJSON(t, filepath.Join(dir, "secrets.json"))
	password := secrets["proxyPassword"]
	if secrets["nordlynxKey"] != nordKey || password == nil || secrets["licenseKey"] != "" {
		t.Errorf("secrets = %v", secrets)
	}
	// Only NordVPN.
	if got := names(t, pfarm(t, dir, "locations", "--json")); !slices.Equal(got, nordNames) {
		t.Errorf("locations = %v", got)
	}
	wantFailure(t, pfarm(t, dir, "add", "us-or-portland"), "not signed in to HMA; run: pfarm login hma")
	wantFailure(t, pfarm(t, dir, "add", "vn-hanoi"), "nordvpn:vn-hanoi")
	wantFailure(t, pfarm(t, dir, "logout", "hma"), "not signed in to HMA")

	// A failed sign-in leaves this one. A key needs no call and replaces it.
	nord.set(401, "")
	try(nordToken, "rejected")
	if got := readJSON(t, filepath.Join(dir, "secrets.json")); got["nordlynxKey"] != nordKey {
		t.Errorf("secrets = %v", got)
	}
	nord.take()
	other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	try(other, "")
	if got := readJSON(t, filepath.Join(dir, "secrets.json")); got["nordlynxKey"] != other || got["proxyPassword"] != password {
		t.Errorf("secrets = %v", got)
	}
	if calls := nord.take(); len(calls) != 0 {
		t.Errorf("a key made calls: %v", calls)
	}

	if found := filesWith(t, dir, nordToken, basic); found != nil {
		t.Errorf("the token is in %v", found)
	}
	if found := filesWith(t, dir, other); !slices.Equal(found, []string{"secrets.json"}) {
		t.Errorf("the key is in %v", found)
	}
	for _, secret := range []string{nordToken, basic, nordKey, other} {
		if strings.Contains(said.String()+serve.stderr.String(), secret) {
			t.Errorf("%q was shown", secret)
		}
	}

	r := pfarm(t, dir, "logout")
	if r.code != 0 || r.stdout != "Signed out of NordVPN: the NordLynx key was deleted.\nAll Ports are stopped; the list of Ports is kept.\n" {
		t.Errorf("logout = %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); !os.IsNotExist(err) {
		t.Errorf("secrets after the last logout: %v", err)
	}
}

func TestSignOutOfOneProvider(t *testing.T) {
	t.Parallel()
	nord := newFakeNord(t)
	f := newFarm(t, "PFARM_TEST_NORDVPN_URL="+nord.url)
	ok(t, f, "add", "us-ny-new-york")
	export := ok(t, f, "export")
	secrets := filepath.Join(f.dir, "secrets.json")
	if r := loginNord(t, f.dir, nordToken); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	both := readJSON(t, secrets)
	if both["licenseKey"] != licenseKey || both["nordlynxKey"] != nordKey {
		t.Errorf("secrets = %v", both)
	}

	wantFailure(t, pfarm(t, f.dir, "logout"), "pfarm logout hma, or pfarm logout nordvpn")
	if got := readJSON(t, secrets); got["licenseKey"] != licenseKey || got["nordlynxKey"] != nordKey {
		t.Errorf("a refused logout changed %v", got)
	}

	// HMA goes on undisturbed.
	r := pfarm(t, f.dir, "logout", "nordvpn")
	if r.code != 0 || !strings.Contains(r.stdout, "still signed in to HMA") || strings.Contains(r.stdout, "Device") {
		t.Errorf("logout nordvpn = %+v", r)
	}
	if got := readJSON(t, secrets); got["nordlynxKey"] != nil || got["licenseKey"] != licenseKey || got["proxyPassword"] != both["proxyPassword"] {
		t.Errorf("secrets = %v", got)
	}
	if rows := f.ls(t); states(rows) != "online" || ok(t, f, "export") != export {
		t.Errorf("rows = %+v", rows)
	}

	// The other way round, with what a crashed write would leave behind.
	if r := loginNord(t, f.dir, nordKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	stray := secrets + ".123.tmp"
	if err := os.WriteFile(stray, []byte(licenseKey), 0o600); err != nil {
		t.Fatal(err)
	}
	r = pfarm(t, f.dir, "logout", "hma")
	if r.code != 0 || !strings.Contains(r.stdout, "still signed in to NordVPN") || !strings.Contains(r.stdout, "Device slot at HMA is not released") {
		t.Errorf("logout hma = %+v", r)
	}
	if found := filesWith(t, f.dir, licenseKey, devicePassword, "refresh-"); found != nil {
		t.Errorf("HMA's secrets are still in %v", found)
	}
	if got := readJSON(t, secrets); got["nordlynxKey"] != nordKey || got["proxyPassword"] != both["proxyPassword"] {
		t.Errorf("secrets = %v", got)
	}
	if rows := f.ls(t); states(rows) != "stopped" {
		t.Errorf("rows = %+v", rows)
	}
	wantFailure(t, pfarm(t, f.dir, "start", "all"), "not signed in to HMA; run: pfarm login hma")

	// Signing in to HMA again keeps NordVPN's key, also after a restart.
	f.serve.stop(t, syscall.SIGTERM)
	if log := f.serve.stderr.String(); strings.Count(log, "signed out of NordVPN") != 1 || strings.Count(log, "signed out of HMA") != 1 {
		t.Errorf("serve logged %s", log)
	}
	f.start(t)
	if r := login(t, f.dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	if got := readJSON(t, secrets); got["nordlynxKey"] != nordKey || got["proxyPassword"] != both["proxyPassword"] {
		t.Errorf("secrets = %v", got)
	}
}

var nordNames = []string{"nordvpn:br-sao-paulo", "nordvpn:vn-hanoi", "nordvpn:vn-ho-chi-minh-city"}

func TestNordLocations(t *testing.T) {
	t.Parallel()
	nord := newFakeNord(t)
	f := newFarm(t, "PFARM_TEST_NORDVPN_URL="+nord.url)
	// Neither a Nord token nor a NordLynx key is an HMA license key: nothing is sent.
	f.hma.take()
	wantFailure(t, login(t, f.dir, nordToken), "pfarm login nordvpn")
	wantFailure(t, login(t, f.dir, nordKey), "pfarm login nordvpn")
	if calls := f.hma.take(); len(calls) != 0 {
		t.Errorf("that reached HMA: %+v", calls)
	}
	if r := loginNord(t, f.dir, nordKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}

	// Both, by country and city.
	all := []string{"au-2-sydney", "nordvpn:br-sao-paulo", "us-ny-new-york", "us-me-portland", "us-or-portland", "nordvpn:vn-hanoi", "nordvpn:vn-ho-chi-minh-city"}
	nord.take()
	if got := names(t, pfarm(t, f.dir, "locations", "--json")); !slices.Equal(got, all) {
		t.Errorf("names = %v", got)
	}
	for filter, want := range map[string][]string{
		"vn":    nordNames[1:],
		"são":   nordNames[:1],
		"austr": {"au-2-sydney"},
		"n":     {"us-ny-new-york"},
	} {
		if got := names(t, pfarm(t, f.dir, "locations", "--json", filter)); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", filter, got, want)
		}
	}
	r := pfarm(t, f.dir, "locations")
	table := strings.Join(strings.Fields(r.stdout), " ")
	for _, row := range []string{
		"nordvpn:br-sao-paulo Brazil (BR) São Paulo 1",
		"nordvpn:vn-hanoi Vietnam (VN) Hanoi (virtual) 2",
		"nordvpn:vn-ho-chi-minh-city Vietnam (VN) Ho Chi Minh City (virtual) 3",
		"us-ny-new-york United States (US) New York ?",
	} {
		if !strings.Contains(table, row) {
			t.Errorf("no %q in:\n%s", row, r.stdout)
		}
	}
	json := pfarm(t, f.dir, "locations", "--json", "hanoi").stdout
	if !strings.Contains(json, `"virtual":true,"servers":2`) {
		t.Errorf("json = %s", json)
	}
	// One request, for all of this.
	if calls := nord.take(); !slices.Equal(calls, []string{"/v1/servers"}) {
		t.Errorf("calls = %v", calls)
	}
	cache := filepath.Join(f.dir, "nordvpn-servers.json")
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("cache: %v, %v", info, err)
	}
	if data, err := os.ReadFile(cache); err != nil || !strings.Contains(string(data), `"ip":"192.0.2.1","publicKey":"AAAA`) {
		t.Errorf("cache = %s, %v", data, err)
	}

	wantFailure(t, pfarm(t, f.dir, "add", "nordvpn:vn-hano"), "close matches:\n  nordvpn:vn-hanoi")
	if rows := f.ls(t); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}

	// NordVPN fails without a list: HMA's is shown.
	nord.setDown(true)
	f.serve.stop(t, syscall.SIGTERM) // it has the list in memory too
	if err := os.Remove(cache); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	r = pfarm(t, f.dir, "locations", "--json")
	if !strings.Contains(r.stderr, "cannot list the Locations of NordVPN") || !slices.Equal(names(t, r), allNames) {
		t.Errorf("NordVPN down = %+v", r)
	}
}
