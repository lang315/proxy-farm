package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/pool"
	"github.com/lang315/proxy-farm/cli/internal/store"
)

// network pretends the connections of Ports: what each Server answers, and which
// Server each Port tried. Guarded by account.mu.
type network struct {
	*ports
	fails map[string]error // by Server; none for one that works
	exits map[string]string
	drops map[int]context.CancelCauseFunc // ends the connection of an online Port
	tries map[int][]string
	valid int64          // the Servers refuse credentials from before this
	udids map[int]string // the Device of each Port's latest connection
}

// newNetwork has the Ports 1, 2 and so on, each on the Server with its number,
// in one Location of so many Servers.
func newNetwork(t *testing.T, ports, servers int) *network {
	t.Helper()
	state := store.State{Version: store.Version, Pools: map[string][]store.Server{}}
	var all []string
	for i := range servers {
		all = append(all, fmt.Sprintf("s%d", i+1))
	}
	state.Pools["L"] = pool.Merge(nil, all, nil, time.Now())
	for i := range ports {
		state.Ports = append(state.Ports, store.Port{Number: i + 1, Location: "loc", LocationKey: "L", Server: all[i], On: true})
	}
	return &network{testPorts(t, state), map[string]error{}, map[string]string{}, map[int]context.CancelCauseFunc{}, map[int][]string{}, 0, map[int]string{}}
}

// run starts a Port. A connection that gets no answer fails after 90 s, or with
// errNoTunnel after 30.
func (n *network) run(number int) *live {
	return n.begin(number, func(ctx context.Context, l *live) error {
		port, err := n.place(ctx, number)
		if err != nil {
			return err
		}
		release, err := n.starts.Slot(ctx)
		if err != nil {
			return err
		}
		release = sync.OnceFunc(release)
		defer release()
		if err := n.starts.Wait(ctx); err != nil {
			return err
		}
		device, _, err := n.credentials(l)
		if err != nil {
			return err
		}
		n.set(func() {
			n.udids[number] = device.UDID
			n.tries[number] = append(n.tries[number], port.Server)
			if err = n.fails[port.Server]; l.credentialsAt < n.valid {
				err = errRefused
			}
		})
		if errors.Is(err, errTimeout) {
			time.Sleep(connectTimeout)
		} else if errors.Is(err, errNoTunnel) {
			time.Sleep(nordTimeout)
		}
		if err != nil {
			return err
		}
		up, drop := context.WithCancelCause(ctx)
		defer drop(nil)
		exitIP := port.Server
		n.set(func() {
			n.drops[number] = drop
			if other := n.exits[port.Server]; other != "" {
				exitIP = other
			}
		})
		if err := n.connected(ctx, number, l, exitIP); err != nil {
			return err
		}
		release()
		<-up.Done()
		return context.Cause(up)
	})
}

func (n *network) fail(err error, servers ...string) {
	n.set(func() {
		for _, s := range servers {
			n.fails[s] = err
		}
	})
}

func (n *network) drop(numbers ...int) {
	n.set(func() {
		for _, number := range numbers {
			n.drops[number](errDropped)
		}
	})
}

func (n *network) tried(number int) (servers string) {
	n.set(func() { servers = strings.Join(n.tries[number], " ") })
	return servers
}

func (n *network) row(t *testing.T, number int) Port {
	t.Helper()
	rows, err := n.list(t.Context(), struct{}{})
	i := slices.IndexFunc(rows, func(r Port) bool { return r.Number == number })
	if err != nil || i < 0 {
		t.Fatalf("no Port %d in %+v, %v", number, rows, err)
	}
	return rows[i]
}

func (n *network) want(t *testing.T, what string, number int, tried, state, lastError string) {
	t.Helper()
	synctest.Wait()
	if got := n.tried(number); got != tried {
		t.Errorf("%s: Port %d tried %q, want %q", what, number, got, tried)
	}
	if r := n.row(t, number); r.State != state || !strings.Contains(r.LastError, lastError) || lastError == "" && r.LastError != "" {
		t.Errorf("%s: row = %+v, want %s %q", what, r, state, lastError)
	}
}

func bubble(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, test)
}

func TestNewServerDeadAfterOneFailure(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 1, 3)
		defer n.close()
		n.fail(errTimeout, "s1", "s2", "s3")
		n.run(1)
		time.Sleep(91 * time.Second)
		n.want(t, "one failure", 1, "s1", stateRetrying, "another Server is next")
		if got := n.state().Ports[0].Server; got != "s1" {
			t.Errorf("it moved to %s before its back-off ended", got)
		}
		// With jitter the 7th failure comes after 2142 to 2898 s, the next try after
		// 3678 s at the earliest.
		time.Sleep(52 * time.Minute)
		// The walk goes at the pace of the back-off: 30 s, 1, 2, 4, 8 and 16 minutes.
		n.want(t, "all dead", 1, "s1 s2 s3 s3 s3 s3 s3", stateRetrying, "no other usable Server is free, so the same one is next")
		// Dead marks end after 2 hours.
		time.Sleep(68 * time.Minute)
		n.fail(nil, "s1")
		time.Sleep(time.Hour)
		synctest.Wait()
		if r := n.row(t, 1); r.State != stateOnline || r.ExitIP != "s1" {
			t.Errorf("row = %+v after %s", r, n.tried(1))
		}
	})
}

func TestDropAndTwoFailures(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 1, 2)
		defer n.close()
		n.run(1)
		for range 5 { // a drop alone never moves it
			time.Sleep(time.Minute)
			synctest.Wait()
			n.drop(1)
		}
		time.Sleep(time.Minute)
		n.want(t, "after five drops", 1, "s1 s1 s1 s1 s1 s1", stateOnline, "")
		if saved, err := store.Load(n.account.dir); err != nil || !saved.Ports[0].Proven || saved.Pools["L"][0].OKAt == 0 {
			t.Errorf("saved %+v, %v", saved, err)
		}

		// One failed connect after the drop, then it works: the count starts over.
		n.set(func() { n.tries[1] = nil })
		n.fail(errTimeout, "s1")
		n.drop(1)
		time.Sleep(130 * time.Second)
		n.want(t, "one failure", 1, "s1", stateRetrying, "does not answer")
		n.fail(nil, "s1")
		time.Sleep(80 * time.Second)
		n.want(t, "back", 1, "s1 s1", stateOnline, "")
		n.fail(errTimeout, "s1")
		n.drop(1)
		// With jitter the second failure comes after 252 to 288 s, the move after
		// 348 to 432 s.
		time.Sleep(5 * time.Minute)
		n.want(t, "two failures", 1, "s1 s1 s1 s1", stateRetrying, "another Server is next")
		time.Sleep(3 * time.Minute)
		n.want(t, "moved", 1, "s1 s1 s1 s1 s2", stateOnline, "")
		if port := n.state().Ports[0]; port.Server != "s2" || !port.Proven {
			t.Errorf("port = %+v", port)
		}
	})
}

func (n *network) state() store.State {
	state, _ := n.account.snapshot()
	return state
}

// Failures with a cause on this machine say nothing about the Server.
func TestLocalFaults(t *testing.T) {
	bubble(t, func(t *testing.T) {
		for _, err := range []error{errPortTaken, errExited, errControlPort} {
			n := newNetwork(t, 2, 4)
			n.fail(err, "s1", "s2")
			n.run(1)
			n.run(2)
			time.Sleep(time.Hour)
			for number, tried := range map[int]string{1: "s1", 2: "s2"} {
				if got := n.tried(number); strings.Trim(got, tried+" ") != "" {
					t.Errorf("%v: Port %d tried %q", err, number, got)
				}
			}
			n.set(func() {
				if n.health.Incident(time.Now()) || n.health.Dead("s1", time.Now()) {
					t.Errorf("%v was held against the network or the Server", err)
				}
			})
			n.close()
		}
	})
}

func TestRefused(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 3)
		defer n.close()
		n.fail(errRefused, "s1", "s3")
		n.run(2)
		time.Sleep(10 * time.Second)
		n.run(1)
		time.Sleep(10 * time.Second)
		n.want(t, "refused", 1, "s1", stateRetrying, "another Server is next")
		time.Sleep(50 * time.Second)
		// s2 works, but the other Port has it.
		n.want(t, "all refused", 1, "s1 s3", stateFailed, "the Server refused the credentials, and loc has no other free Server")
		fullAt := n.state().AttemptsFullAt
		time.Sleep(24 * time.Hour)
		n.want(t, "a day later", 1, "s1 s3", stateFailed, "refused the credentials")
		if n.state().AttemptsFullAt != fullAt {
			t.Error("it used attempts with nothing to connect to")
		}
		if saved, err := store.Load(n.account.dir); err != nil || saved.Pools["L"][0].RefusedAt == 0 {
			t.Errorf("saved %+v, %v", saved, err)
		}
		runs, _, err := n.switchOn(Selection{Number: 1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		<-runs[0].settled // a start does not hang
		n.want(t, "after a start", 1, "s1 s3", stateFailed, "refused the credentials")

		// A new Server is used without a command.
		if err := n.learn("L", []string{"s2", "s4"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		n.want(t, "a new Server", 1, "s1 s3 s4", stateOnline, "")

		// So are the refused ones, after 7 days. The credentials are new enough to
		// be good.
		n.set(func() { n.account.state.Device.CredentialsAt = time.Now().UnixMilli() })
		n.fail(errRefused, "s4")
		n.fail(nil, "s1", "s3")
		n.drop(1)
		time.Sleep(10 * time.Minute)
		n.want(t, "refused after a drop", 1, "s1 s3 s4 s4", stateFailed, "refused the credentials")
		time.Sleep(6 * 24 * time.Hour)
		if err := n.learn("L", []string{"s1", "s2", "s3", "s4"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		n.want(t, "7 days later", 1, "s1 s3 s4 s4 s1", stateOnline, "")
	})
}

func TestIncidentMovesNoPort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 6, 12)
		defer n.close()
		for i := range 6 {
			n.run(i + 1)
		}
		time.Sleep(time.Minute)
		// The network of this machine is gone for 10 minutes. The probes notice
		// within 30 s.
		for i := range 12 {
			n.fail(errTimeout, fmt.Sprintf("s%d", i+1))
		}
		for i := range 6 {
			n.drop(i + 1)
			time.Sleep(5 * time.Second)
		}
		time.Sleep(10 * time.Minute)
		n.set(func() { clear(n.fails) })
		time.Sleep(35 * time.Minute)
		for i := range 6 {
			own := fmt.Sprintf("s%d", i+1)
			if r := n.row(t, i+1); r.State != stateOnline || r.ExitIP != own || strings.Trim(n.tried(i+1), own+" ") != "" {
				t.Errorf("row = %+v, tried %s", r, n.tried(i+1))
			}
		}
	})
}

// For so long that the retries of the Ports are minutes apart, and no Incident
// joins them.
func TestLongOutageMovesNoPort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 6, 12)
		defer n.close()
		for i := range 6 {
			n.run(i + 1)
		}
		time.Sleep(time.Minute)
		for i := range 12 {
			n.fail(errTimeout, fmt.Sprintf("s%d", i+1))
		}
		for i := range 6 {
			n.drop(i + 1)
			time.Sleep(5 * time.Second)
		}
		time.Sleep(12 * time.Hour)
		n.set(func() {
			for number, l := range n.live {
				if l.misses != 0 {
					t.Errorf("Port %d would move at its next failure or the one after: %d misses", number, l.misses)
				}
			}
			clear(n.fails)
		})
		time.Sleep(35 * time.Minute)
		for i := range 6 {
			own := fmt.Sprintf("s%d", i+1)
			if r := n.row(t, i+1); r.State != stateOnline || r.ExitIP != own || strings.Trim(n.tried(i+1), own+" ") != "" {
				t.Errorf("row = %+v, tried %s", r, n.tried(i+1))
			}
		}
	})
}

// Once another Port shows that the network works, a dead Server is left.
func TestDeadServerBesideOnlinePort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 3)
		defer n.close()
		n.run(1)
		n.run(2)
		time.Sleep(time.Minute)
		n.fail(errTimeout, "s1", "s2")
		n.drop(1)
		time.Sleep(20 * time.Second) // no Incident
		n.drop(2)
		time.Sleep(6 * time.Hour)
		if tried := n.tried(1) + " " + n.tried(2); strings.Contains(tried, "s3") {
			t.Fatalf("moved with no Port online: %s", tried)
		}
		n.fail(nil, "s2")
		time.Sleep(4 * time.Hour) // s1 is no longer dead at the end
		synctest.Wait()
		if r := n.row(t, 1); r.State != stateOnline || r.ExitIP != "s3" {
			t.Errorf("row = %+v after %s", r, n.tried(1))
		}

		n.fail(errTimeout, "s3")
		n.fail(nil, "s1")
		n.set(func() { n.tries[1] = nil })
		n.drop(1)
		time.Sleep(15 * time.Minute)
		n.want(t, "the other one online all the time", 1, "s3 s3 s1", stateOnline, "")
		n.want(t, "undisturbed", 2, n.tried(2), stateOnline, "")
	})
}

// Ports that cannot come online whatever the network does are no reason to wait.
func TestDeadServerBesideStuckPort(t *testing.T) {
	for name, err := range map[string]error{"port taken": errPortTaken, "every Server refuses": errRefused, "stopped": nil} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newNetwork(t, 2, 3)
				defer n.close()
				n.set(func() {
					next := n.account.state
					next.Ports, next.Pools = slices.Clone(next.Ports), maps.Clone(next.Pools)
					next.Ports[1].LocationKey, next.Ports[1].Server = "M", "m1"
					next.Pools["M"] = pool.Merge(nil, []string{"m1"}, nil, time.Now())
					n.account.state = next
				})
				n.fail(err, "m1")
				n.run(2)
				synctest.Wait()
				if err == nil {
					if _, err := n.stop(t.Context(), Selection{Number: 2}); err != nil {
						t.Fatal(err)
					}
				}
				n.fail(errTimeout, "s1")
				n.run(1)
				time.Sleep(3 * time.Minute)
				n.want(t, "moved", 1, "s1 s2", stateOnline, "")
			})
		})
	}
}

// The first failure is judged before the second one shows that it was no
// accident: its mark stays, but the Port does not move while the Incident lasts.
func TestFirstFailureOfIncident(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 3, 5)
		defer n.close()
		n.fail(errTimeout, "s1", "s2")
		n.run(3) // online, or no failure would count
		synctest.Wait()
		n.run(1)
		synctest.Wait()
		n.run(2) // 2 to 5 s later
		time.Sleep(102 * time.Second)
		dead := func(server string) (dead bool) {
			n.set(func() { dead = n.health.Dead(server, time.Now()) })
			return dead
		}
		if !dead("s1") || dead("s2") {
			t.Errorf("dead: s1 %v, s2 %v", dead("s1"), dead("s2"))
		}
		n.fail(nil, "s1", "s2")
		time.Sleep(time.Minute)
		n.want(t, "first", 1, "s1 s1", stateOnline, "")
		n.want(t, "second", 2, "s2 s2", stateOnline, "")
		if dead("s1") {
			t.Error("s1 works and is still dead")
		}
	})
}

func TestSameExitIP(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 3)
		defer n.close()
		n.set(func() { n.exits["s1"], n.exits["s2"] = "x", "x" })
		n.run(1)
		time.Sleep(time.Second)
		n.run(2)
		time.Sleep(20 * time.Second)
		n.want(t, "first", 1, "s1", stateOnline, "")
		n.want(t, "second", 2, "s2", stateRetrying, "the Exit IP is the same as that of Port 1: x; another Server is next")
		time.Sleep(time.Minute)
		n.want(t, "moved", 2, "s2 s3", stateOnline, "")

		// With no other Server it is not online beside the first, nor in a hurry.
		n.set(func() { n.exits["s3"] = "x" })
		n.drop(2)
		time.Sleep(time.Hour)
		if tries := len(strings.Fields(n.tried(2))); tries > 10 {
			t.Errorf("%d tries", tries)
		}
		if r := n.row(t, 2); r.State != stateRetrying || !strings.Contains(r.LastError, "no other usable Server is free") {
			t.Errorf("row = %+v", r)
		}
		n.want(t, "never moved", 1, "s1", stateOnline, "")
	})
}

// The client of a start is gone before HMA has answered.
func TestStartInterrupted(t *testing.T) {
	state := onePort()
	state.Ports[0].On = false
	p := testPorts(t, state)
	defer p.close()
	p.health.Bury(state.Ports[0].Server, time.Now()) // so that it asks HMA
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.start(ctx, Selection{All: true}); !errors.Is(err, context.Canceled) || p.only(t).State != stateStopped {
		t.Errorf("err = %v, row = %+v", err, p.only(t))
	}
}

// Two Ports that look for a Server at the same moment get different ones, and
// one that is stopped or removed meanwhile stays so.
func TestPlace(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 4, 6)
		defer n.close()
		n.set(func() {
			for i := range 4 {
				n.health.Bury(fmt.Sprintf("s%d", i+1), time.Now())
			}
		})
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := n.place(cancelled, 1); !errors.Is(err, context.Canceled) || n.state().Ports[0].Server != "s1" {
			t.Errorf("a stopped Port moved: %+v, %v", n.state().Ports[0], err)
		}
		got := make([]string, 4)
		for i := range 4 {
			go func() {
				port, err := n.place(t.Context(), i+1)
				if err != nil {
					t.Error(err)
				}
				got[i] = port.Server
			}()
		}
		synctest.Wait()
		slices.Sort(got)
		if len(slices.Compact(slices.Clone(got))) != 4 || !slices.Contains(got, "s5") || !slices.Contains(got, "s6") {
			t.Errorf("Servers = %v", got)
		}
		saved, err := store.Load(n.account.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range saved.Ports {
			if !slices.Contains(got, port.Server) {
				t.Errorf("%s was not saved: %+v", port.Server, saved.Ports)
			}
		}
	})
}

func TestRediscover(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newNetwork(t, 2, 3)
		n.set(func() {
			next := n.account.state
			next.Ports = slices.Clone(next.Ports)
			next.Ports[1].LocationKey = "M"
			next.Ports = append(next.Ports, store.Port{Number: 3, LocationKey: "M", Server: "m3", On: true},
				store.Port{Number: 4, LocationKey: "OFF", Server: "o4"}, store.Port{Number: 5, LocationKey: "HELD", Server: "h5", On: true})
			next.Pools = maps.Clone(next.Pools)
			next.Pools["UNUSED"] = next.Pools["L"]
			n.account.state = next
			n.holdBack(next.Ports[4], "over the limit")
		})
		for i := range 3 {
			n.run(i + 1)
		}
		var asked []string // guarded by account.mu
		var problem error
		n.wg.Go(func() {
			n.rediscover(func(_ context.Context, keys []string) map[string]error {
				failed := map[string]error{}
				n.set(func() {
					for _, key := range keys {
						asked = append(asked, key)
						failed[key] = problem
					}
				})
				return failed
			})
		})
		want := func(what string, wait time.Duration, keys ...string) {
			t.Helper()
			time.Sleep(wait)
			synctest.Wait()
			n.set(func() {
				if !slices.Equal(asked, keys) {
					t.Errorf("%s: asked for %v, want %v", what, asked, keys)
				}
				asked = nil
			})
		}
		want("at first", 10*time.Minute-1)
		want("after 10 minutes", 1, "L", "M")
		want("before the next", 10*time.Minute-1)
		n.set(func() { problem = errDown })
		want("after 20 minutes", 1, "L", "M")
		want("after a failure", 20*time.Minute-1)
		want("20 minutes later", 1, "L", "M")
		want("an outage of a day", 24*time.Hour, slices.Repeat([]string{"L", "M"}, 13)...)
		n.set(func() { problem = nil })
		want("back", 2*time.Hour, "L", "M")
		want("every 10 minutes again", time.Hour, slices.Repeat([]string{"L", "M"}, 6)...)
		if _, err := n.stop(t.Context(), Selection{All: true}); err != nil {
			t.Fatal(err)
		}
		want("nothing is on", 24*time.Hour)
		n.close()
	})
}
