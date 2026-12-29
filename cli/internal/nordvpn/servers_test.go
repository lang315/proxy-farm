package nordvpn

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

// SERVERS_URL of the app, without the host, written out.
const appServersURL = "/v1/servers?limit=16384&filters[servers_technologies][identifier]=wireguard_udp&" +
	"filters[servers_groups][id]=11&fields[servers.hostname]&fields[servers.station]&fields[servers.load]&" +
	"fields[servers.status]&fields[servers.groups.id]&fields[servers.locations.country.id]&" +
	"fields[servers.locations.country.city.id]&fields[servers.locations.country.code]&" +
	"fields[servers.locations.country.name]&fields[servers.locations.country.city.name]&" +
	"fields[servers.technologies.identifier]&fields[servers.technologies.metadata]&" +
	"fields[servers.technologies.pivot.status]&fields[servers.specifications.identifier]&" +
	"fields[servers.specifications.values]"

// serve answers the list request with this.
func serve(t *testing.T, status int, body string) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Method + " " + r.URL.RequestURI(); got != "GET "+appServersURL {
			t.Errorf("request = %s", got)
		}
		// The list is public.
		if r.Header.Get("Authorization") != "" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("headers = %v", r.Header)
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// describe writes a Location as "name Country/City virtual: ip@load key*".
func describe(l Location) string {
	out := l.Name + " " + l.CountryCode + " " + l.Country + "/" + l.City
	if l.Virtual {
		out += " virtual"
	}
	out += ":"
	for _, s := range l.Pool {
		out += " " + s.IP.String() + "@" + s.PublicKey[:1]
		if s.Virtual {
			out += "*"
		}
	}
	return out
}

func locationsOf(t *testing.T, body string) (out []string) {
	t.Helper()
	list, err := serve(t, 200, body).Locations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range list {
		if l.Key != l.Name || l.Servers != len(l.Pool) {
			t.Errorf("Location = %+v", l)
		}
		out = append(out, describe(l))
	}
	return out
}

// testdata/servers.json is samplePayload() of the app's
// providers/nordvpn/fixtures/sample-servers.ts; the results are those of its
// servers.test.ts.
func TestLocationsAsTheApp(t *testing.T) {
	body, err := os.ReadFile("testdata/servers.json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"nordvpn:br-sao-paulo BR Brazil/São Paulo: 203.0.113.10@C",
		"nordvpn:vn-hanoi VN Vietnam/Hanoi virtual: 192.0.2.1@A* 192.0.2.3@A*",
		// equal load: by IP, as numbers
		"nordvpn:vn-ho-chi-minh-city VN Vietnam/Ho Chi Minh City virtual: 198.51.100.45@B* 198.51.100.111@B* 198.51.100.67@B*",
	}
	if got := locationsOf(t, string(body)); !slices.Equal(got, want) {
		t.Errorf("got:\n%s", strings.Join(got, "\n"))
	}
}

// server is one record with a key, in this city.
func server(ip, city, cityID, more string) string {
	return `{"station":"` + ip + `",` + more + `"locations":[{"country":{"code":"xx","city":{"id":` + cityID + `,"name":"` + city + `"}}}],` +
		`"technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"` + strings.Repeat("A", 43) + `="}]}]}`
}

func TestLocationsOddRecords(t *testing.T) {
	got := locationsOf(t, "["+strings.Join([]string{
		// What is missing does not count against a Server; no load is the worst one.
		server("192.0.2.2", "Bare", "1", ``),
		server("192.0.2.1", "Bare", "1", `"load":99,`),
		server("192.0.2.1", "Bare", "1", `"load":1,`), // again: the first stays
		server("192.0.2.3", "Bare", "0", `"load":"odd",`),
		server("192.0.2.4", "Bare", "1", `"groups":[],`),
		server("2001:db8::1", "Bare", "1", ``),
		server("192.0.2.05", "Bare", "1", ``),
		`7`, `null`,
		// Accents do not matter for one city, but two cities stay two.
		server("192.0.2.7", "Zurich", "9", ``),
		server("192.0.2.8", "Zürich", "8", ``),
	}, ",")+"]")
	want := []string{
		"nordvpn:xx-bare XX XX/Bare: 192.0.2.1@A 192.0.2.2@A 192.0.2.3@A",
		"nordvpn:xx-zurich XX XX/Zürich: 192.0.2.8@A",
		"nordvpn:xx-zurich-9 XX XX/Zurich: 192.0.2.7@A",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%s", strings.Join(got, "\n"))
	}
}

// The expected slugs are citySlug of the app, in lower case.
func TestSlug(t *testing.T) {
	for city, want := range map[string]string{
		"São Paulo":        "sao-paulo",
		"Ho Chi Minh City": "ho-chi-minh-city",
		"Bogotá":           "bogota",
		"Reykjavík":        "reykjavik",
		"İstanbul":         "istanbul",
		"Chișinău":         "chisinau",
		"Hà Nội":           "ha-noi",
		"St. John's":       "st-john-s",
		"Tromsø":           "troms", // ø is a letter of its own, here as there
		"東京":               "",
	} {
		if got := slug(city); got != want {
			t.Errorf("slug(%q) = %q, want %q", city, got, want)
		}
	}
}

func TestLocationsFailures(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"503":         {503, "[]", "status 503"},
		"redirect":    {307, "", "status 307"},
		"not JSON":    {200, "<html>", "not a list"},
		"not a list":  {200, `{"errors":1}`, "not a list"},
		"empty":       {200, "[]", "no usable Server"},
		"null":        {200, "null", "no usable Server"},
		"none usable": {200, "[" + server("192.0.2.1", "A", "1", `"status":"offline",`) + "]", "no usable Server"},
		// Cut off, it would not be a list; it must say why.
		"too large": {200, "[" + strings.Repeat(" ", maxList) + "]", "larger than 32 MB"},
	} {
		t.Run(name, func(t *testing.T) {
			list, err := serve(t, c.status, c.body).Locations(t.Context())
			if list != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Locations = %v, %v; want %q", list, err, c.want)
			}
		})
	}
	// Far more than a sign-in answer may be.
	big := "[" + strings.Repeat(" ", 6<<20) + server("192.0.2.1", "A", "1", ``) + "]"
	if got := locationsOf(t, big); len(got) != 1 {
		t.Errorf("6 MB answer: %v", got)
	}
}
