package pool

import (
	"slices"
	"testing"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func every(string) bool  { return true }
func none(string) bool { return false }

func ips(known []store.Server) (all []string) {
	for _, s := range known {
		all = append(all, s.IP)
	}
	return all
}

func TestMerge(t *testing.T) {
	known := Merge(nil, []string{"a", "b", "c", "d"}, none, start)
	known = Accepted(known, "b", start)
	known = Refuse(known, "c", start)
	later := start.Add(59 * time.Minute)
	known = Merge(known, []string{"e", "b"}, none, later)
	if got := ips(known); !slices.Equal(got, []string{"e", "b", "a", "c", "d"}) {
		t.Errorf("after 59 minutes: %v", got)
	}
	if known[1].OKAt != start.UnixMilli() || known[1].SeenAt != later.UnixMilli() {
		t.Errorf("b = %+v", known[1])
	}
	// a is held, c is refused and must not come back as an unknown Server.
	known = Merge(known, []string{"e"}, func(ip string) bool { return ip == "a" }, start.Add(time.Hour))
	if got := ips(known); !slices.Equal(got, []string{"e", "b", "a", "c"}) {
		t.Errorf("after an hour: %v", got)
	}
	known = Merge(known, []string{"e"}, none, start.Add(refusedFor))
	if got := ips(known); !slices.Equal(got, []string{"e"}) {
		t.Errorf("after the refusal: %v", got)
	}
	// Seen in the future: the clock was set back by a year.
	if got := ips(Merge(known, []string{"f"}, none, start.AddDate(-1, 0, 0))); !slices.Equal(got, []string{"f"}) {
		t.Errorf("after the clock was set back: %v", got)
	}
}

func TestBest(t *testing.T) {
	known := Merge(nil, []string{"a", "b", "c", "d"}, none, start)
	want := func(what, ip string, now time.Time, allowed func(string) bool) {
		t.Helper()
		if got, ok := Best(known, now, allowed); got != ip || ok != (ip != "") {
			t.Errorf("%s: %q, want %q", what, got, ip)
		}
	}
	want("HMA's order", "a", start, every)
	known = Accepted(known, "c", start)
	known = Accepted(known, "b", start.Add(time.Second))
	want("most recent success", "b", start, every)
	want("not allowed", "c", start, func(ip string) bool { return ip != "b" })
	known = Refuse(known, "b", start)
	want("refused", "c", start, every)
	want("refused for 7 days", "c", start.Add(refusedFor-1), every)
	want("after 7 days", "b", start.Add(refusedFor), every)
	want("nothing", "", start, none)

	// Set back a little, the mark still counts; set back by a year, it ends.
	want("clock set back", "c", start.Add(-time.Hour), every)
	want("clock set back far", "b", start.AddDate(-1, 0, 0), every)

	forgiven := Forgive(map[string][]store.Server{"x": known})["x"]
	if Refused(forgiven, "b", start) || !Refused(known, "b", start) {
		t.Error("Forgive must return a changed copy")
	}
	if Refused(Accepted(known, "b", start), "b", start) {
		t.Error("still refused after it worked")
	}
	if !Refused(Refuse(nil, "new", start), "new", start) {
		t.Error("a Server that was not known cannot be refused")
	}
}

func TestDead(t *testing.T) {
	h := NewHealth()
	if h.Dead("a", start) {
		t.Error("dead without a reason")
	}
	h.Bury("a", start)
	for after, want := range map[time.Duration]bool{0: true, deadFor - 1: true, deadFor: false, -time.Hour: true, -deadFor: false} {
		if h.Dead("a", start.Add(after)) != want {
			t.Errorf("%v later: dead = %v", after, !want)
		}
	}
	h.Revive("a")
	if h.Dead("a", start) {
		t.Error("still dead")
	}
}

func TestIncident(t *testing.T) {
	h := NewHealth()
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	for _, c := range []struct {
		second, port int
		want         bool
	}{
		{0, 1, false},
		{5, 1, false}, // the same Port again is no second witness
		{20, 2, false},
		{34, 1, true},   // 14 s after the other one
		{150, 1, true},  // alone, but within 2 minutes: extended
		{269, 3, true},  // extended again
		{389, 1, false}, // 2 minutes without a failure
		{404, 2, false}, // 15 s are too far apart
	} {
		if got := h.Failed(c.port, at(c.second)); got != c.want {
			t.Errorf("Port %d at %d s: incident = %v", c.port, c.second, got)
		}
		if got := h.Incident(at(c.second)); got != c.want {
			t.Errorf("incident at %d s = %v", c.second, got)
		}
	}
	h.Failed(1, at(405))
	if !h.Incident(at(524)) || h.Incident(at(525)) || h.Incident(at(-3600)) {
		t.Error("an Incident must end after 2 minutes, and when the clock is set back")
	}
}
