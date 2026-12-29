package daemon

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/engine"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// other is a second Provider that never refuses anything.
type other struct {
	*ports
	out   bool             // signed out; guarded by account.mu, like calls
	calls []string         // what may reach a network
	all   []store.Location // what it sells instead of the two below
	fail  error            // of the list
	hang  chan struct{}    // recheck waits for it, if set
}

func (o *other) call(what string) { o.set(func() { o.calls = append(o.calls, what) }) }

func (o *other) ready() error {
	if o.out {
		return notSignedIn("not signed in to the other")
	}
	return nil
}
func (o *other) problem() string { return "" }
func (o *other) denied() error   { return nil }
func (o *other) tryNow()         {}
func (o *other) recheck(context.Context) error {
	o.call("recheck")
	if o.hang != nil {
		<-o.hang
	}
	return nil
}
func (o *other) upkeep(context.Context) { o.call("upkeep") }
func (o *other) locations(context.Context) ([]store.Location, string, error) {
	if o.fail != nil {
		return nil, "", o.fail
	}
	if o.all != nil {
		return o.all, "", nil
	}
	return []store.Location{{Name: "nordvpn:xx-a", Key: "nordvpn:xx-a", CountryCode: "XX"}, {Name: "nordvpn:xx-b", Key: "nordvpn:xx-b", CountryCode: "XX"}}, "", nil
}
func (o *other) discover(_ context.Context, keys []string) map[string]error {
	o.call("discover " + strings.Join(keys, " "))
	return nil
}
func (o *other) held() error { return nil }
func (o *other) allow()      {}
func (o *other) tunnel(store.Port, *live) (engine.Config, func(outcome), error) {
	return engine.Config{}, func(outcome) {}, nil
}
func (o *other) refused(_ context.Context, _ int, _ *live, err error) (error, bool) {
	return err, false
}

// newTwo is newNetwork(2, 4) with Port 2 moved to the other Provider, whose
// Location has the Servers n1 to n3.
func newTwo(t *testing.T) (*network, *other) {
	n := newNetwork(t, 2, 4)
	o := &other{ports: n.ports}
	n.nordvpn, n.locations = o, &locations{account: n.account}
	next := n.account.state
	next.Ports = slices.Clone(next.Ports)
	next.Ports[1].Location, next.Ports[1].LocationKey, next.Ports[1].Server = "nordvpn:xx-a", "nordvpn:xx-a", "n1"
	next.Pools = maps.Clone(next.Pools)
	for _, s := range []string{"n1", "n2", "n3"} {
		next.Pools["nordvpn:xx-a"] = append(next.Pools["nordvpn:xx-a"], store.Server{IP: s, SeenAt: time.Now().UnixMilli()})
	}
	n.account.state = next
	return n, o
}

// HMA refuses the sign-in and its password is stale: that is no matter of the
// other Provider's Ports, nor do they say anything about HMA's.
func TestProblemOfOneProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		defer n.close()
		problem := refusedSignIn(errDown)
		fetches := n.credentialsOf(8*24*time.Hour, &problem)
		n.run(2)
		time.Sleep(10 * time.Second)

		// Its being online does not speak for HMA's password.
		n.refetchOld(t.Context())
		n.wantFetches(t, "Port 1 is on", fetches, 0)
		n.fail(errRefused, "s1")
		n.run(1)
		time.Sleep(15 * time.Second)
		n.wantFetches(t, "refused once beside a Port of the other", fetches, 1)
		n.want(t, "HMA's", 1, "s1", stateFailed, "HMA refused to renew the sign-in")
		n.want(t, "the other's", 2, "n1", stateOnline, "")

		// Nor does the problem stop it from reconnecting, or a user from moving it.
		n.drop(2)
		time.Sleep(time.Minute)
		n.want(t, "after a drop", 2, "n1 n1", stateOnline, "")
		out, err := n.start(t.Context(), Selection{Number: 2})
		if err != nil || len(out) != 1 || out[0].Problem != "" {
			t.Errorf("start = %+v, %v", out, err)
		}
		n.wantFetches(t, "after a start of the other's Port", fetches, 1)
		n.set(func() {
			if n.account.state.Device.RetryAt == 0 {
				t.Error("that ended the pause of HMA's sign-in")
			}
			if !slices.Equal(o.calls, []string{"recheck", "upkeep"}) {
				t.Errorf("calls = %v", o.calls)
			}
		})

		// New credentials wake HMA's Port and leave a failed one of the other alone.
		n.fail(nil, "s1")
		n.set(func() {
			n.live[2].state = stateFailed
			device := *n.account.state.Device
			device.CredentialsAt, device.Problem, device.RetryAt = time.Now().UnixMilli(), "", 0
			if err := n.account.adopt(n.account.secrets, device); err != nil {
				t.Error(err)
			}
			if n.live[2].state != stateFailed || n.live[1].state != stateQueued {
				t.Errorf("states = %s, %s", n.live[1].state, n.live[2].state)
			}
			n.live[2].state = stateOnline
		})
	})
}

func TestOldPasswordBesideOtherProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, _ := newTwo(t)
		defer n.close()
		var problem error
		fetches := n.credentialsOf(8*24*time.Hour, &problem)
		n.run(2)
		if _, err := n.stop(t.Context(), Selection{Number: 1}); err != nil {
			t.Fatal(err)
		}
		n.refetchOld(t.Context())
		n.wantFetches(t, "only a Port of the other Provider is on", fetches, 1)
	})
}

// Being signed out of one Provider holds back its own Ports only.
func TestSignedOutOfOneProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		defer n.close()
		n.run(1)
		n.run(2)
		time.Sleep(10 * time.Second)
		if _, _, err := n.signOut(HMA); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		n.want(t, "signed out of HMA", 1, "s1", stateStopped, "")
		n.want(t, "signed out of HMA", 2, "n1", stateOnline, "")
		if err := n.ready(); err != nil {
			t.Errorf("ready = %v", err)
		}
		if out, err := n.start(t.Context(), Selection{All: true}); err != nil || len(out) != 2 || out[1].Problem != "" ||
			out[0].Problem != "Port 1 was not started: not signed in to HMA; run: pfarm login hma" {
			t.Errorf("start = %+v, %v", out, err)
		}
		if _, _, err := n.create(store.Location{Name: "loc", Key: "L"}, 1); err != errNotSignedInHMA {
			t.Errorf("create = %v", err)
		}
		if out, err := n.listLocations(t.Context(), LocationsRequest{}); err != nil || len(out.Locations) != 2 || out.Locations[0].Servers != 3 {
			t.Errorf("locations = %+v, %v", out, err)
		}

		// The other way round, after a restart of serve.
		n.set(func() {
			o.out = true
			n.account.secrets.LicenseKey, n.account.state.Device = "TEST00", &store.Device{CredentialsAt: time.Now().UnixMilli()}
			n.live[2].cancel()
			delete(n.live, 1)
		})
		synctest.Wait()
		n.recover()
		n.want(t, "signed out of the other", 2, "n1", stateFailed, "not signed in to the other")
		if err := n.ready(); err != nil {
			t.Errorf("ready = %v", err)
		}
	})
}

// A Provider that does not answer holds up its own part of a start only.
func TestStartAsksSideBySide(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		defer n.close()
		hma := &other{ports: n.ports, hang: make(chan struct{})}
		n.hma = hma
		n.run(1)
		n.run(2)
		time.Sleep(10 * time.Second)
		ended := make(chan error, 1)
		go func() {
			_, err := n.start(t.Context(), Selection{All: true})
			ended <- err
		}()
		synctest.Wait()
		n.set(func() {
			if !slices.Equal(hma.calls, []string{"recheck"}) || !slices.Equal(o.calls, []string{"recheck", "upkeep"}) {
				t.Errorf("calls = %v and %v", hma.calls, o.calls)
			}
		})
		close(hma.hang)
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
}

// Close matches come from every Provider that has a list, whichever the name is of.
func TestFindSuggestsFromAll(t *testing.T) {
	n, o := newTwo(t)
	defer n.close()
	hma := &other{ports: n.ports}
	n.hma = hma
	hanoi := store.Location{Name: "vn-hanoi", Key: "VN", Country: "Vietnam", CountryCode: "VN", City: "Hanoi"}
	nord := hanoi
	nord.Name, nord.Key = "nordvpn:vn-hanoi", "nordvpn:vn-hanoi"
	hma.all, o.all = []store.Location{hanoi}, []store.Location{nord}
	check := func(what, name string, want ...string) {
		t.Helper()
		l, err := n.find(t.Context(), name)
		if err == nil {
			t.Errorf("%s: found %+v", what, l)
			return
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q is missing in %v", what, w, err)
			}
		}
	}
	const hmas, nords = "\n  vn-hanoi", "\n  nordvpn:vn-hanoi"
	if l, err := n.find(t.Context(), "vn-hanoi"); err != nil || l != hanoi {
		t.Errorf("HMA's own = %+v, %v", l, err)
	}
	check("both", "hanoi", hmas, nords)
	check("a typing mistake", "vn-hanio", hmas, nords)
	o.fail = errNord
	check("NordVPN is down", "hanoi", hmas)
	o.fail = nil
	hma.fail = errDown
	check("HMA is down", "vn-hanoi", errDown.Error(), nords)
	hma.fail = errNotSignedInHMA
	check("signed in to NordVPN only", "vn-hanoi", "pfarm login hma", nords)
	check("a typing mistake there", "vn-hanio", "not signed in", nords)
	check("nothing like it", "atlantis", "not signed in")
	o.fail = errNord
	check("nothing at all", "vn-hanoi", "not signed in")
}

// Each Provider is asked for its own Locations, on a timer of its own.
func TestRediscoverByProvider(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n, o := newTwo(t)
		n.run(1)
		n.run(2)
		asked := map[string]int{} // guarded by account.mu
		n.wg.Go(func() {
			n.rediscover(func(_ context.Context, keys []string) map[string]error {
				failed := map[string]error{}
				n.set(func() {
					for _, key := range keys {
						asked[key]++
						if key == "L" {
							failed[key] = errDown
						}
					}
				})
				return failed
			})
		})
		time.Sleep(time.Hour + time.Minute)
		n.set(func() {
			if want := map[string]int{"L": 2, "nordvpn:xx-a": 6}; !maps.Equal(asked, want) {
				t.Errorf("asked = %v, want %v", asked, want)
			}
			o.calls = nil
		})
		n.discover(t.Context(), []string{"nordvpn:xx-a"})
		others, err := n.sameCountry(t.Context(), "nordvpn:xx-a")
		if err != nil || len(others) != 1 || others[0].Name != "nordvpn:xx-b" {
			t.Errorf("sameCountry = %+v, %v", others, err)
		}
		if l, err := n.find(t.Context(), " NordVPN:xx-A"); err != nil || l.Key != "nordvpn:xx-a" {
			t.Errorf("find = %+v, %v", l, err)
		}
		n.set(func() {
			if !slices.Equal(o.calls, []string{"discover nordvpn:xx-a"}) {
				t.Errorf("calls = %v", o.calls)
			}
		})
		n.close()
	})
}

// In an outage of one Provider the other's online Port proves nothing.
func TestFailureBesideOtherProvider(t *testing.T) {
	n, _ := newTwo(t)
	defer n.close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n.set(func() {
		n.live[1] = &live{state: stateConnecting, ctx: ctx}
		n.live[2] = &live{state: stateOnline, ctx: ctx}
		if n.otherOnline(1) || n.otherTrying(1) {
			t.Error("a Port of the other Provider counts")
		}
		n.live[3] = &live{state: stateOnline, ctx: ctx}
		next := n.account.state
		next.Ports = append(slices.Clone(next.Ports), store.Port{Number: 3, LocationKey: "L", Server: "s3", On: true})
		n.account.state = next
		if !n.otherOnline(1) || n.otherOnline(2) {
			t.Error("the Port of the same Provider does not count, or counts for the other")
		}
	})
}
