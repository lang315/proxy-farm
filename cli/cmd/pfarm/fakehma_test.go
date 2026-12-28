package main_test

// The fake HMA backend: both hosts (Avast license and se-platform) on one
// loopback server. Response shapes follow the TypeScript client tests. Later
// commands add their endpoints to mux.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	licenseKey     = "TEST00-TEST11-TEST22"
	licenseID      = "cba31cd9-3f1c-4e75"
	tenant         = "11111111-2222-3333-4444-555555555555"
	hmaTenant      = "3bfdc5ab-a90f-4503-8349-34d0991d33a3"
	accessToken    = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDB9.sig-access" // expires in 2100
	expiredToken   = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjF9.sig-expired"
	refreshToken   = "refresh-token-abc123"
	devicePassword = "DEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEADDEAD"
	caPEM          = "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----"

	licensePath   = "/v1/query/get-exact-application-licenses"
	associatePath = "/aladdin/v1/authorization/associate-license"
	passagePath   = "/passage/v6/devices/"
	geosPath      = "/discovery/v12/geos"
	discoverPath  = "/discovery/v9/discover"
	renewPath     = "/elysium/v1/renew"
)

var udid = "U1." + tenant + ".hma101." + strings.Repeat("AB", 32)

type hmaCall struct {
	method, path, body string
	header             http.Header
	query              string
}

type fakeHMA struct {
	server *httptest.Server
	mux    *http.ServeMux

	mu    sync.Mutex
	calls []hmaCall
	// fail answers the paths starting with its key instead of the handler.
	fail map[string]http.HandlerFunc
	// session answers the next associations.
	session object
	// refresh is the refresh token that the next renewal takes; it works once.
	refresh  string
	renewals int
	// servers are the OpenVPN Servers of each location_key.
	servers map[string][]string
}

func newFakeHMA(t *testing.T) *fakeHMA {
	t.Helper()
	f := &fakeHMA{mux: http.NewServeMux(), fail: map[string]http.HandlerFunc{},
		session: object{"device_udid": udid, "access_token": accessToken, "refresh_token": refreshToken},
		servers: map[string][]string{
			"US-NY-NEW-YORK": {"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"},
			"US-OR-PORTLAND": {"198.51.100.1"},
		}}
	f.mux.HandleFunc("POST "+licensePath, func(w http.ResponseWriter, r *http.Request) {
		var in struct{ WalletKeys []string }
		json.NewDecoder(r.Body).Decode(&in)
		if len(in.WalletKeys) != 1 || !strings.HasPrefix(in.WalletKeys[0], "TEST") {
			reply(w, []any{})
			return
		}
		reply(w, []any{map[string]any{"id": licenseID, "walletKeys": in.WalletKeys, "mode": "PAID"}})
	})
	f.mux.HandleFunc("POST "+associatePath, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.refresh = f.session["refresh_token"].(string)
		reply(w, f.session)
	})
	f.mux.HandleFunc("POST "+renewPath, func(w http.ResponseWriter, r *http.Request) {
		var in object
		json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		if in["grant_type"] != "refresh_token" || in["refresh_token"] != f.refresh {
			w.WriteHeader(401)
			return
		}
		f.renewals++
		f.refresh = "refresh-renewed-" + strconv.Itoa(f.renewals)
		reply(w, object{"access_token": f.session["access_token"], "refresh_token": f.refresh})
	})
	f.mux.HandleFunc("PUT "+passagePath+"{udid}/credentials", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"status": map[string]any{"code": 0}, "data": map[string]any{"credentials": map[string]any{
			"device_udid": r.PathValue("udid"), "device_password": devicePassword, "openvpn_ca_certificate": caPEM,
		}}})
	})
	f.mux.HandleFunc("GET "+geosPath, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, geos)
	})
	f.mux.HandleFunc("GET "+discoverPath, func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Query().Get("location_key")
		// Not to be used: another protocol, another city, IPv6.
		ips := []object{
			{"ip": "192.0.2.1", "protocol": "wireguard", "geo": object{"location_key": key}},
			{"ip": "192.0.2.2", "protocol": "openvpn", "geo": object{"location_key": "US-WA-SEATTLE"}},
			{"ip": "2001:db8::1", "protocol": "openvpn", "geo": object{"location_key": key}},
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, ip := range f.servers[key] {
			ips = append(ips, object{"ip": ip, "protocol": "openvpn", "ports": []int{443}, "udp_ports": []int{1194}, "geo": object{"location_key": key}})
		}
		reply(w, object{"status": object{"code": 0}, "data": object{"current_time": 1792775155, "expires_at": 1792775275, "ips": ips}})
	})
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		f.mu.Lock()
		f.calls = append(f.calls, hmaCall{r.Method, r.URL.Path, string(body), r.Header.Clone(), r.URL.RawQuery})
		var fail http.HandlerFunc
		for prefix, h := range f.fail {
			if strings.HasPrefix(r.URL.Path, prefix) {
				fail = h
			}
		}
		f.mu.Unlock()
		if fail != nil {
			fail(w, r)
			return
		}
		f.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

type object = map[string]any

func city(key, name, state string) object {
	return object{"location_key": key, "location_city": name, "state": state}
}

// geos is the answer of discovery/v12/geos. Two Portlands, and everything that
// must not be listed: an inactive country, an inactive city, a country with none.
var geos = object{"status": object{"code": 0}, "data": object{"geos": []object{
	{"location_key": "US", "country_code": "US", "country": "United States", "state": "active", "cities": []object{
		city("US-OR-PORTLAND", "Portland", "active"),
		city("US-ME-PORTLAND", "Portland", "active"),
		city("US-NY-NEW-YORK", "New York", "active"),
		city("US-XX-GONE", "Gone", "inactive"),
	}},
	{"location_key": "AU", "country_code": "AU", "country": "Australia", "cities": []object{
		{"location_key": "AU-2-SYDNEY", "location_name": "Sydney"},
	}},
	{"location_key": "ZZ", "country_code": "ZZ", "country": "Nowhere", "state": "inactive", "cities": []object{
		city("ZZ-1-LOST", "Lost", "active"),
	}},
	{"location_key": "AQ", "country_code": "AQ", "country": "Antarctica", "state": "active", "cities": []object{}},
}}}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// serve prepares `pfarm serve` against this backend.
func (f *fakeHMA) serve(dir string) *exec.Cmd {
	cmd := command(dir, "serve")
	cmd.Env = append(cmd.Env, "PFARM_TEST_HMA_URL="+f.server.URL)
	return cmd
}

func (f *fakeHMA) setFail(prefix string, h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.fail)
	if h != nil {
		f.fail[prefix] = h
	}
}

// setSession changes what the next associations answer.
func (f *fakeHMA) setSession(udid, access, refresh string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.session = object{"device_udid": udid, "access_token": access, "refresh_token": refresh}
}

// take returns the calls seen since the last take.
func (f *fakeHMA) take() []hmaCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}
