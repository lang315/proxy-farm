// Package pool knows the Servers of a Location and which of them can be used. It
// is plain logic: the caller passes the time and keeps the lock.
package pool

import (
	"maps"
	"slices"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

const (
	refusedFor = 7 * 24 * time.Hour
	deadFor    = 2 * time.Hour

	// Failures of two Ports this close together are an Incident, which lasts until
	// nothing has failed for incidentFor.
	together    = 15 * time.Second
	incidentFor = 2 * time.Minute

	// HMA replaces its Servers often, and NordVPN's least loaded ones change with every
	// list. One that is no longer named is forgotten after this.
	staleAfter = time.Hour
)

// within says whether at is less than d away from now, on either side: a mark
// from the future means that the clock was set back, and must still end. Round
// drops the monotonic clock, which stands still while a laptop sleeps.
func within(at, now time.Time, d time.Duration) bool {
	return now.Round(0).Sub(at).Abs() < d
}

// Merge adds the Provider's latest answer to the known Servers of its Location, in
// the order of the answer. A Server that is missing from it stays for an hour, or while it is held
// or set aside as refused.
func Merge(known []store.Server, found []string, held func(ip string) bool, now time.Time) []store.Server {
	var merged []store.Server
	for _, ip := range found {
		s := find(known, ip)
		s.SeenAt = now.UnixMilli()
		merged = append(merged, s)
	}
	for _, s := range known {
		if !slices.Contains(found, s.IP) && (within(time.UnixMilli(s.SeenAt), now, staleAfter) || held(s.IP) || refused(s, now)) {
			merged = append(merged, s)
		}
	}
	return merged
}

func find(known []store.Server, ip string) store.Server {
	if i := slices.IndexFunc(known, func(s store.Server) bool { return s.IP == ip }); i >= 0 {
		return known[i]
	}
	return store.Server{IP: ip}
}

// PublicKey returns the key of a Server; empty if there is none.
func PublicKey(known []store.Server, ip string) string { return find(known, ip).PublicKey }

func update(known []store.Server, s store.Server) []store.Server {
	known = slices.Clone(known)
	if i := slices.IndexFunc(known, func(o store.Server) bool { return o.IP == s.IP }); i >= 0 {
		known[i] = s
		return known
	}
	return append(known, s)
}

// Accepted returns the Servers after a connection to ip that worked.
func Accepted(known []store.Server, ip string, now time.Time) []store.Server {
	s := find(known, ip)
	s.OKAt, s.RefusedAt = now.UnixMilli(), 0
	return update(known, s)
}

// Refuse returns the Servers after ip refused the credentials.
func Refuse(known []store.Server, ip string, now time.Time) []store.Server {
	s := find(known, ip)
	s.RefusedAt = now.UnixMilli()
	return update(known, s)
}

// Forgive drops every refusal: they say nothing about new credentials.
func Forgive(pools map[string][]store.Server) map[string][]store.Server {
	pools = maps.Clone(pools)
	for key, known := range pools {
		known = slices.Clone(known)
		for i := range known {
			known[i].RefusedAt = 0
		}
		pools[key] = known
	}
	return pools
}

func refused(s store.Server, now time.Time) bool {
	return s.RefusedAt != 0 && within(time.UnixMilli(s.RefusedAt), now, refusedFor)
}

// Refused says whether ip refused the credentials in the last 7 days.
func Refused(known []store.Server, ip string, now time.Time) bool {
	return refused(find(known, ip), now)
}

// Best returns the allowed Server with the most recent success, or else the first
// one in the Provider's order, but none that refused the credentials.
func Best(known []store.Server, now time.Time, allowed func(ip string) bool) (ip string, ok bool) {
	var best store.Server
	for _, s := range known {
		if allowed(s.IP) && !refused(s, now) && (best.IP == "" || s.OKAt > best.OKAt) {
			best = s
		}
	}
	return best.IP, best.IP != ""
}

// Health is what serve knows about the Servers of one Provider and forgets when it
// ends.
type Health struct {
	dead     map[string]time.Time
	failed   map[int]time.Time // by Port number
	incident time.Time         // its latest failure
}

func NewHealth() *Health {
	return &Health{dead: map[string]time.Time{}, failed: map[int]time.Time{}}
}

// Failed records that a Port lost its connection or got none, and says whether
// that is part of an Incident, which says nothing about its Server.
func (h *Health) Failed(port int, now time.Time) (incident bool) {
	now = now.Round(0)
	incident = h.Incident(now)
	for other, at := range h.failed {
		incident = incident || other != port && within(at, now, together)
	}
	h.failed[port] = now
	if incident {
		h.incident = now
	}
	return incident
}

func (h *Health) Incident(now time.Time) bool { return within(h.incident, now, incidentFor) }

// Bury sets a Server aside for 2 hours.
func (h *Health) Bury(ip string, now time.Time) { h.dead[ip] = now.Round(0) }

// Revive ends that early.
func (h *Health) Revive(ip string) { delete(h.dead, ip) }

func (h *Health) Dead(ip string, now time.Time) bool { return within(h.dead[ip], now, deadFor) }
