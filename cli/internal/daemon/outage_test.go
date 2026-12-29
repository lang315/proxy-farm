package daemon

// What a problem with one Provider means for the other's Ports.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// side is one Provider in a network of both.
type side struct {
	name    string
	first   int    // its first Port number
	ports   int    // how many it has
	servers string // the prefix of its Servers, which are numbered from 1
	silence error  // what a Server that does not answer looks like
}

func (s side) server(i int) string { return fmt.Sprintf("%s%d", s.servers, i+1) }

// newBoth has HMA's Ports 1, 2 and so on, and NordVPN's 101, 102 and so on, whose
// key is good. Each is on the Server with its number, and 3 more are free.
func newBoth(t *testing.T, hma, nord int) (*network, side, side) {
	t.Helper()
	n := newNetwork(t, hma, hma+3)
	h, o := side{"HMA", 1, hma, "s", errTimeout}, side{"NordVPN", 101, nord, "n", errNoTunnel}
	n.account.secrets.NordLynxKey = testKey("a")
	next := n.account.state
	next.Ports, next.Pools = slices.Clone(next.Ports), maps.Clone(next.Pools)
	var all []string
	for i := range nord + 3 {
		all = append(all, o.server(i))
		if i < nord {
			next.Ports = append(next.Ports, store.Port{Number: o.first + i, Location: nordLocation, LocationKey: nordLocation, Server: o.server(i), On: true})
		}
	}
	next.Pools[nordLocation] = pool.Merge(nil, all, nil, time.Now())
	n.account.state = next
	return n, h, o
}

func (n *network) runAll(sides ...side) {
	for _, s := range sides {
		for i := range s.ports {
			n.run(s.first + i)
			synctest.Wait() // so that they queue in this order
		}
	}
}

// silence makes no Server of a Provider answer.
func (n *network) silence(s side) {
	for i := range s.ports + 3 {
		n.fail(s.silence, s.server(i))
	}
}

// eachWay runs a test with each Provider as the one that has the problem.
func eachWay(t *testing.T, hma, nord int, test func(t *testing.T, n *network, bad, good side)) {
	for _, name := range []string{"HMA", "NordVPN"} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n, bad, good := newBoth(t, hma, nord)
				defer n.close()
				if name != bad.name {
					bad, good = good, bad
				}
				test(t, n, bad, good)
			})
		})
	}
}

// One Provider is silent for 12 hours. The other's Ports stay where they are, but
// for one whose Server dies in the middle of the Incident: it moves by the usual
// rule.
func TestOutageOfOneProvider(t *testing.T) {
	eachWay(t, 6, 6, func(t *testing.T, n *network, bad, good side) {
		n.runAll(bad, good)
		time.Sleep(3 * time.Minute)
		n.silence(bad)
		for i := range bad.ports {
			n.drop(bad.first + i)
			time.Sleep(5 * time.Second)
		}
		time.Sleep(30 * time.Second)
		n.set(func() {
			if now := time.Now(); !n.healthOf(n.providerOf(bad.first)).Incident(now) || n.healthOf(n.providerOf(good.first)).Incident(now) {
				t.Errorf("want an Incident of %s and none of %s", bad.name, good.name)
			}
		})
		n.fail(good.silence, good.server(0))
		n.drop(good.first)
		time.Sleep(12 * time.Hour)
		synctest.Wait()

		own, next := good.server(0), good.server(good.ports)
		n.want(t, "its Server died", good.first, strings.Join([]string{own, own, own, next}, " "), stateOnline, "")
		for i := 1; i < good.ports; i++ {
			n.want(t, "undisturbed", good.first+i, good.server(i), stateOnline, "")
		}
		n.set(func() { clear(n.fails) })
		time.Sleep(35 * time.Minute)
		synctest.Wait()
		for i := range bad.ports {
			own := bad.server(i)
			if r := n.row(t, bad.first+i); r.State != stateOnline || r.ExitIP != own || strings.Trim(n.tried(bad.first+i), own+" ") != "" {
				t.Errorf("after the outage: %+v, tried %s", r, n.tried(bad.first+i))
			}
		}
	})
}

// What ls says of a dead Server, and that a connection ends its mark, go by the
// Provider's own Incidents and marks too.
func TestMarksOfOneProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, _, o := newBoth(t, 2, 2)
		defer n.close()
		outlook := func(what, want string) {
			t.Helper()
			n.set(func() {
				if got, failed := n.outlook(o.first, "why"); got != want || failed {
					t.Errorf("%s: %q, %v; want %q", what, got, failed, want)
				}
			})
		}
		incident := func(first int) {
			n.set(func() {
				health := n.healthOf(n.providerOf(first))
				health.Failed(first, time.Now())
				health.Failed(first+1, time.Now())
			})
		}
		n.set(func() {
			for i := range o.ports + 3 {
				n.nordHealth.Bury(o.server(i), time.Now())
			}
		})
		const alone = "why; no other usable Server is free, so the same one is next"
		outlook("all dead", alone)
		incident(1)
		outlook("an Incident of HMA", alone)
		incident(o.first)
		outlook("an Incident of its own", "why")
		n.set(func() {
			for _, number := range []int{1, 101, 102} {
				n.live[number] = &live{state: stateConnecting, ctx: t.Context(), misses: 1}
			}
			n.judge(101, n.live[101], errNoTunnel)
			if n.live[1].misses != 1 || n.live[101].misses != 0 || n.live[102].misses != 0 {
				t.Errorf("misses = %d, %d, %d; want only HMA's kept", n.live[1].misses, n.live[101].misses, n.live[102].misses)
			}
		})

		n.run(o.first)
		time.Sleep(time.Minute)
		n.want(t, "it works", o.first, "n1", stateOnline, "")
		n.set(func() {
			if n.nordHealth.Dead("n1", time.Now()) || !n.nordHealth.Dead("n2", time.Now()) {
				t.Error("n1 works and is still dead, or n2 no longer is")
			}
			// Nor does rotate choose a dead one.
			if server, found := n.nextServer(n.account.state, n.port(o.first)); found {
				t.Errorf("rotate would move to %s, which is dead", server)
			}
			n.nordHealth.Revive("n4")
			if server, _ := n.nextServer(n.account.state, n.port(o.first)); server != "n4" {
				t.Errorf("rotate would move to %q, want n4", server)
			}
		})
	})
}

// What one silent Provider costs the other through the start queue and the bucket,
// which they share.
func TestCostOfOutage(t *testing.T) {
	eachWay(t, 6, 6, func(t *testing.T, n *network, bad, good side) {
		online := func() (online int) {
			n.set(func() {
				for i := range good.ports {
					if n.live[good.first+i].state == stateOnline {
						online++
					}
				}
			})
			return online
		}
		until := func(ports int) time.Duration {
			start := time.Now()
			for online() < ports {
				if time.Sleep(time.Second); time.Since(start) > time.Hour {
					t.Fatalf("%d Ports of %s online after an hour", online(), good.name)
				}
			}
			return time.Since(start)
		}
		// A restart, with the silent one's Ports first in the queue.
		n.silence(bad)
		n.runAll(bad, good)
		first, all := until(1), until(good.ports)
		t.Logf("start with %s silent: the first Port of %s is online after %v, all %d after %v", bad.name, good.name, first, good.ports, first+all)
		if first+all > 5*time.Minute {
			t.Errorf("%v until all are online", first+all)
		}
		// Then a drop every 10 minutes for 12 hours. The back-off is 24 to 36 s.
		var sum, most time.Duration
		const drops = 72
		for i := range drops {
			time.Sleep(10 * time.Minute)
			n.drop(good.first + i%good.ports)
			synctest.Wait()
			took := until(good.ports)
			sum, most = sum+took, max(most, took)
		}
		t.Logf("%d drops: back after %v on average, %v at most", drops, (sum / drops).Round(time.Second), most)
		if most > 4*time.Minute || sum/drops > time.Minute {
			t.Errorf("back after %v on average, %v at most", sum/drops, most)
		}
	})
}

// NordVPN gives the Exit IP to the connection, not to the Server.
func TestExitIPOfConnection(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, h, o := newBoth(t, 1, 2)
		defer n.close()
		exit := func(server, ip string) { n.set(func() { n.exits[server] = ip }) }
		exit("n1", "a")
		exit("n2", "b")
		n.runAll(h, o)
		time.Sleep(time.Minute)
		exit("n1", "c")
		n.drop(101)
		time.Sleep(time.Minute)
		n.want(t, "another one after a drop", 101, "n1 n1", stateOnline, "")
		if r := n.row(t, 101); r.ExitIP != "c" {
			t.Errorf("row = %+v", r)
		}

		// The one that comes later leaves, whichever Provider the other is of.
		for _, taken := range []string{"b", "s1"} {
			n.set(func() { n.tries[101] = nil })
			own := n.state().Ports[1].Server
			exit(own, taken)
			n.drop(101)
			time.Sleep(3 * time.Minute)
			synctest.Wait()
			tried := strings.Fields(n.tried(101))
			if r := n.row(t, 101); r.State != stateOnline || r.ExitIP == taken || len(tried) != 2 || tried[0] != own || tried[1] == own {
				t.Errorf("Exit IP %s: %+v after %v", taken, r, tried)
			}
		}
		n.want(t, "undisturbed", 102, "n2", stateOnline, "")
		n.want(t, "undisturbed", 1, "s1", stateOnline, "")
	})
}

// Both sell the country, but only its own Provider is asked, once.
func TestSameCountryOfOneProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		defer n.close()
		country := func(names ...string) (all []store.Location) {
			for _, name := range names {
				all = append(all, store.Location{Name: name, Key: name, CountryCode: "XX"})
			}
			return all
		}
		hma := &other{ports: n.ports, all: country("L", "xx-b", "xx-c")}
		n.hma, o.all = hma, country("nordvpn:xx-a", "nordvpn:xx-b", "nordvpn:xx-c")
		for key, want := range map[string]string{"L": "xx-b xx-c", "nordvpn:xx-a": "nordvpn:xx-b nordvpn:xx-c"} {
			others, err := n.sameCountry(t.Context(), key)
			var names []string
			for _, l := range others {
				names = append(names, l.Name)
			}
			if got := strings.Join(names, " "); err != nil || got != want {
				t.Errorf("%s: %s, %v; want %s", key, got, err, want)
			}
		}
	})
}
