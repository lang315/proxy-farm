package nordvpn

// The public server list, with the request and the rules of the desktop app
// (app/src/main/providers/nordvpn/servers.ts).

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

// LocationPrefix begins the name of every Location.
const LocationPrefix = "nordvpn:"

// The id of the group "Standard VPN servers". Without the filter the list also
// holds Servers that an ordinary account cannot use.
const standardGroup = 11

// serversPath asks for the whole list at once. The fields keep it at about 5 MB
// instead of 27.
var serversPath = "/v1/servers?limit=16384&filters[servers_technologies][identifier]=wireguard_udp" +
	"&filters[servers_groups][id]=" + strconv.Itoa(standardGroup) + "&fields[" + strings.Join([]string{
	"servers.hostname",
	"servers.station",
	"servers.load",
	"servers.status",
	"servers.groups.id",
	"servers.locations.country.id",
	"servers.locations.country.city.id",
	"servers.locations.country.code",
	"servers.locations.country.name",
	"servers.locations.country.city.name",
	"servers.technologies.identifier",
	"servers.technologies.metadata",
	"servers.technologies.pivot.status",
	"servers.specifications.identifier",
	"servers.specifications.values",
}, "]&fields[") + "]"

// Far above the size of the real list.
const maxList = 32 << 20

// Location is one city with its usable Servers, the least loaded first.
type Location struct {
	store.Location          // Servers is len(Pool), Virtual whether all of Pool is
	Pool           []Server `json:"pool"`
}

type Server struct {
	IP        netip.Addr `json:"ip"`
	PublicKey string     `json:"publicKey"` // its own WireGuard key
	Load      float64    `json:"load"`      // percent
	Virtual   bool       `json:"virtual,omitempty"`
}

// Locations fetches the list. It is public: no credential is sent. An answer
// with no usable Server is an error.
func (c *Client) Locations(ctx context.Context) ([]Location, error) {
	client := *c.http
	client.Timeout = 30 * time.Second
	status, body, err := c.get(ctx, &client, serversPath, "", maxList+1)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrNetwork, err)
	case status < 200 || status > 299:
		return nil, fmt.Errorf("%w: it answered with status %d", ErrNetwork, status)
	case len(body) > maxList:
		return nil, fmt.Errorf("NordVPN's server list is larger than %d MB, more than pfarm reads", maxList>>20)
	}
	list, err := parse(body)
	if err == nil && len(list) == 0 {
		err = fmt.Errorf("it has no usable Server")
	}
	if err != nil {
		return nil, fmt.Errorf("NordVPN's server list cannot be used: %w", err)
	}
	return list, nil
}

// record is one server of the answer. A field that is missing does not count
// against it.
type record struct {
	Station string  `json:"station"`
	Load    any     `json:"load"`
	Status  *string `json:"status"`
	Groups  []struct {
		ID int `json:"id"`
	} `json:"groups"`
	Locations []struct {
		Country struct {
			Code string `json:"code"`
			Name string `json:"name"`
			City struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Metadata   []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"metadata"`
		Pivot struct {
			Status *string `json:"status"`
		} `json:"pivot"`
	} `json:"technologies"`
	Specifications []struct {
		Identifier string `json:"identifier"`
		Values     []struct {
			Value any `json:"value"`
		} `json:"values"`
	} `json:"specifications"`
}

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

var notInSlug = regexp.MustCompile(`[^a-z0-9]+`)

// slug is a city as its name has it: accents folded, then words joined by
// dashes. A letter that is not an accented one, such as ø, is dropped, as the
// desktop app does.
func slug(city string) string {
	folded := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFD.String(city))
	return strings.Trim(notInSlug.ReplaceAllString(folded, "-"), "-")
}

// server returns the usable Server of one record, with its Location.
func (r record) server() (l store.Location, city int, s Server, ok bool) {
	offline := func(status *string) bool { return status != nil && *status != "online" }
	ip, err := netip.ParseAddr(r.Station)
	if err != nil || !ip.Is4() || offline(r.Status) || len(r.Locations) == 0 {
		return
	}
	standard := r.Groups == nil
	for _, g := range r.Groups {
		standard = standard || g.ID == standardGroup
	}
	country := r.Locations[0].Country
	l.CountryCode, l.City = strings.ToUpper(country.Code), strings.TrimSpace(country.City.Name)
	l.Country = cmp.Or(country.Name, l.CountryCode)
	if !standard || !countryCode.MatchString(l.CountryCode) || slug(l.City) == "" {
		return
	}
	l.Name = LocationPrefix + strings.ToLower(l.CountryCode) + "-" + slug(l.City)
	for _, t := range r.Technologies {
		if t.Identifier != "wireguard_udp" || offline(t.Pivot.Status) {
			continue
		}
		for _, m := range t.Metadata {
			if key, _ := m.Value.(string); m.Name == "public_key" && IsKey(key) {
				s = Server{IP: ip, PublicKey: key, Load: 100}
			}
		}
	}
	if s.PublicKey == "" {
		return
	}
	if load, ok := r.Load.(float64); ok {
		s.Load = load
	}
	for _, spec := range r.Specifications {
		if spec.Identifier != "virtual_location" {
			continue
		}
		for _, v := range spec.Values {
			s.Virtual = s.Virtual || v.Value == true || v.Value == "true"
		}
	}
	return l, country.City.ID, s, true
}

// parse groups the usable Servers by Location, sorted by name.
func parse(body []byte) ([]Location, error) {
	var answer []json.RawMessage
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("it is not a list: %w", err)
	}
	type usable struct {
		store.Location
		city   int
		server Server
	}
	var all []usable
	// Two cities with one name would be one Location with the Servers of both:
	// the first id keeps the name, so that it does not depend on the order. The
	// desktop app does merge them.
	first := map[string]int{}
	for _, raw := range answer {
		var r record
		json.Unmarshal(raw, &r) // what does not fit stays empty
		l, city, s, ok := r.server()
		if !ok {
			continue
		}
		all = append(all, usable{l, city, s})
		if city != 0 && (first[l.Name] == 0 || city < first[l.Name]) {
			first[l.Name] = city
		}
	}
	byName := map[string]*Location{}
	seen := map[string]bool{} // name and IP
	for _, u := range all {
		name := u.Name
		if u.city != 0 && u.city != first[name] {
			name += "-" + strconv.Itoa(u.city)
		}
		l := byName[name]
		if l == nil {
			if name != u.Name {
				log.Printf("NordVPN names two cities %q; the second is listed as %s", u.City, name)
			}
			l = &Location{Location: u.Location}
			l.Name, l.Key = name, name
			byName[name] = l
		}
		if id := name + " " + u.server.IP.String(); !seen[id] {
			seen[id] = true
			l.Pool = append(l.Pool, u.server)
		}
	}
	list := make([]Location, 0, len(byName))
	for _, l := range byName {
		slices.SortFunc(l.Pool, func(a, b Server) int { return cmp.Or(cmp.Compare(a.Load, b.Load), a.IP.Compare(b.IP)) })
		l.Servers = len(l.Pool)
		l.Virtual = !slices.ContainsFunc(l.Pool, func(s Server) bool { return !s.Virtual })
		list = append(list, *l)
	}
	slices.SortFunc(list, func(a, b Location) int { return strings.Compare(a.Name, b.Name) })
	return list, nil
}
