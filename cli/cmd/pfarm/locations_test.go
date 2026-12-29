package main_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// signedIn returns a state directory with a running, signed-in serve.
func signedIn(t *testing.T) (string, *fakeHMA, *server) {
	t.Helper()
	dir, hma := stateDir(t), newFakeHMA(t)
	s := startServe(t, hma.serve(dir))
	if r := login(t, dir, licenseKey); r.code != 0 {
		t.Fatalf("login = %+v", r)
	}
	hma.take()
	return dir, hma, s
}

// names runs `locations --json` and returns the names listed.
func names(t *testing.T, r result) []string {
	t.Helper()
	var list []struct{ Name, Country, CountryCode, City string }
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil || r.code != 0 || list == nil {
		t.Fatalf("locations = %+v, %v", r, err)
	}
	out := []string{}
	for _, l := range list {
		if l.Country == "" || l.CountryCode == "" || l.City == "" {
			t.Errorf("incomplete Location %+v", l)
		}
		out = append(out, l.Name)
	}
	return out
}

var allNames = []string{"au-2-sydney", "us-ny-new-york", "us-me-portland", "us-or-portland"}

// agedCache makes the cached list look old.
func agedCache(t *testing.T, dir string, age time.Duration) {
	t.Helper()
	path := filepath.Join(dir, "locations.json")
	cache := readJSON(t, path)
	cache["fetchedAt"] = time.Now().Add(-age).UnixMilli()
	data, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLocationsListAndRequest(t *testing.T) {
	t.Parallel()
	dir, hma, _ := signedIn(t)

	if got := names(t, pfarm(t, dir, "locations", "--json")); !slices.Equal(got, allNames) {
		t.Errorf("names = %v", got)
	}
	calls := hma.take()
	// The list only: no discovery, and no token.
	if len(calls) != 1 || calls[0].method != "GET" || calls[0].path != geosPath || calls[0].body != "" {
		t.Fatalf("calls = %+v", calls)
	}
	wantHeaders(t, calls[0], seHeaders(tenant, map[string]string{"SE-Client-Locale": "en-US"}))

	table := pfarm(t, dir, "locations")
	lines := strings.Split(strings.TrimSpace(table.stdout), "\n")
	if table.code != 0 || len(lines) != 5 || strings.Join(strings.Fields(lines[0]), " ") != "NAME COUNTRY CITY SERVERS" ||
		strings.Join(strings.Fields(lines[2]), " ") != "us-ny-new-york United States (US) New York ?" {
		t.Errorf("table = %+v", table)
	}

	us := allNames[1:]
	for filter, want := range map[string][]string{
		"us":            us, // a country code, not a part of "Australia"
		"UNITED states": us,
		"portLAND":      {"us-me-portland", "us-or-portland"},
		"york":          {"us-ny-new-york"},
		"austr":         {"au-2-sydney"},
		"syd":           {"au-2-sydney"},
		"nowhere":       {},
		"gone":          {},
	} {
		if got := names(t, pfarm(t, dir, "locations", "--json", filter)); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", filter, got, want)
		}
	}
	// The flag may also follow the filter.
	if got := names(t, pfarm(t, dir, "locations", "york", "--json")); !slices.Equal(got, []string{"us-ny-new-york"}) {
		t.Errorf("york --json = %v", got)
	}
	if calls := hma.take(); len(calls) != 0 {
		t.Errorf("a fresh list was fetched again: %+v", calls)
	}
	if r := pfarm(t, dir, "locations", "a", "b"); r.code != 2 {
		t.Errorf("two filters = %+v", r)
	}
}

func TestLocationsCache(t *testing.T) {
	t.Parallel()
	dir, hma, s := signedIn(t)
	list := func() result { return pfarm(t, dir, "locations", "--json") }
	names(t, list())
	cache := filepath.Join(dir, "locations.json")
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache: %v, %v", info, err)
	}
	hma.take()

	s.stop(t, os.Interrupt)
	startServe(t, hma.serve(dir))
	agedCache(t, dir, 11*time.Hour)
	names(t, list())
	if calls := hma.take(); len(calls) != 0 {
		t.Errorf("an 11 h old list was fetched again after a restart: %+v", calls)
	}

	agedCache(t, dir, 13*time.Hour)
	if r := list(); r.stderr != "" || !slices.Equal(names(t, r), allNames) {
		t.Errorf("refresh = %+v", r)
	}
	if calls := hma.take(); len(calls) != 1 {
		t.Errorf("a 13 h old list: %d calls, want 1", len(calls))
	}

	// HMA fails or answers nothing useful: the old list, with a warning.
	for name, h := range map[string]http.HandlerFunc{
		"cut":   func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"503":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"error": func(w http.ResponseWriter, _ *http.Request) { reply(w, object{"status": object{"code": 7}}) },
		"empty": func(w http.ResponseWriter, _ *http.Request) { reply(w, object{"status": object{"code": 0}}) },
	} {
		agedCache(t, dir, 13*time.Hour)
		hma.setFail(geosPath, h)
		r := list()
		if !strings.Contains(r.stderr, "warning") || !slices.Equal(names(t, r), allNames) {
			t.Errorf("%s: %+v", name, r)
		}
		// Go resends a GET once when a kept-alive connection closes without
		// an answer; more than that would be a retry of our own.
		limit := 1
		if name == "cut" {
			limit = 2
		}
		if got := len(hma.take()); got < 1 || got > limit {
			t.Errorf("%s: %d calls, want at most %d", name, got, limit)
		}
	}

	// Without a list to fall back on it is an error.
	if err := os.WriteFile(cache, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	hma.setFail(geosPath, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	wantFailure(t, list(), "network problem")
	hma.setFail("", nil)
	names(t, list())
}

func TestLocationsNeedsLogin(t *testing.T) {
	t.Parallel()
	dir, hma := stateDir(t), newFakeHMA(t)
	startServe(t, hma.serve(dir))
	wantFailure(t, pfarm(t, dir, "locations"), "pfarm login")
	if calls := hma.take(); len(calls) != 0 {
		t.Errorf("calls = %+v", calls)
	}
	// A cached list does not replace a login.
	login(t, dir, licenseKey)
	names(t, pfarm(t, dir, "locations", "--json"))
	pfarm(t, dir, "logout")
	wantFailure(t, pfarm(t, dir, "locations"), "pfarm login")
}

func TestLocationsDoesNotBlockOtherCommands(t *testing.T) {
	t.Parallel()
	dir, hma, _ := signedIn(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	hma.setFail(geosPath, func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		<-release
		reply(w, geos)
	})
	done := make(chan result, 1)
	go func() { done <- pfarm(t, dir, "locations", "--json") }()
	select {
	case <-arrived:
	case <-time.After(patience):
		t.Fatal("no request for the list")
	}
	for _, c := range []string{"ls", "logout"} {
		if r := pfarm(t, dir, c); r.code != 0 {
			t.Errorf("%s = %+v", c, r)
		}
	}
	select {
	case r := <-done:
		t.Errorf("locations did not wait for HMA: %+v", r)
	default:
	}
	close(release)
	names(t, <-done)
}
