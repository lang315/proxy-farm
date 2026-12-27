package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lang315/proxy-farm/cli/internal/store"
)

// Inside synctest the clock is a fake one, which the timers follow.

var errDown = errors.New("down")

func testPorts(t *testing.T, state store.State) *ports {
	t.Helper()
	state.Device = &store.Device{CredentialsAt: time.Now().UnixMilli()}
	a, err := openAccount(t.TempDir(), state, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	a.secrets.LicenseKey = "TEST00-TEST11-TEST22"
	return newPorts(t.Context(), a, nil, "", DefaultListen, 12, Options{})
}

// begin runs a Port with a pretended connection.
func (p *ports) begin(number int, hold func(ctx context.Context, l *live) error) *live {
	ctx, cancel := context.WithCancel(p.ctx)
	l := &live{state: stateQueued, ctx: ctx, cancel: cancel, settled: make(chan struct{}), done: make(chan struct{})}
	p.set(func() { p.live[number] = l })
	p.wg.Go(func() {
		defer close(l.done)
		p.keep(ctx, number, l, func() error { return hold(ctx, l) })
	})
	return l
}

func onePort() store.State {
	return store.State{Ports: []store.Port{{Number: 31001, Server: "203.0.113.1", On: true}}}
}

func (p *ports) only(t *testing.T) Port {
	t.Helper()
	rows, err := p.list(t.Context(), struct{}{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	return rows[0]
}

// wantStep checks that a wait is the nominal one, give or take 20%.
func wantStep(t *testing.T, what string, got, nominal time.Duration) {
	t.Helper()
	if got < nominal*8/10 || got > min(nominal*12/10, 30*time.Minute) {
		t.Errorf("%s: waited %v, want about %v", what, got, nominal)
	}
}

func TestBackoffBelongsToPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := testPorts(t, onePort())
		defer p.close()
		attempts, up := 0, false // guarded by account.mu
		var gate sync.Mutex      // held while no attempt may end
		l := p.begin(31001, func(ctx context.Context, l *live) error {
			gate.Lock()
			defer gate.Unlock()
			comesUp := false
			p.set(func() {
				attempts++
				if comesUp = up; up {
					l.online("203.0.113.1")
				}
			})
			if comesUp {
				time.Sleep(time.Second)
			}
			return errDown
		})
		look := func() (n int, next time.Time) {
			p.set(func() { n, next = attempts, l.next })
			return n, next
		}
		tried := 0
		// failed checks that one more attempt has just failed and what ls says now.
		failed := func(what string, nominal time.Duration) {
			t.Helper()
			synctest.Wait()
			tried++
			row := p.only(t)
			n, next := look()
			if row.State != stateRetrying || row.LastError != "down" || row.ExitIP != "" || n != tried {
				t.Fatalf("%s: %d attempts, want %d; row = %+v", what, n, tried, row)
			}
			wantStep(t, what, time.Until(next), nominal)
			if d := next.Sub(row.NextAttempt); d < 0 || d >= time.Second {
				t.Errorf("%s: ls says %v, it is %v", what, row.NextAttempt, next)
			}
		}
		wait := func() {
			t.Helper()
			_, next := look()
			time.Sleep(time.Until(next) - 1)
			synctest.Wait()
			if n, _ := look(); n != tried {
				t.Fatalf("%d attempts before the back-off ended, want %d", n, tried)
			}
			time.Sleep(1)
		}
		for i, minutes := range []float64{0.5, 1, 2, 4, 8, 16, 30, 30} {
			failed(fmt.Sprintf("failure %d", i+1), time.Duration(minutes*float64(time.Minute)))
			wait()
		}
		failed("last failure", 30*time.Minute)

		// Online for a moment is enough to start over.
		p.set(func() { up = true })
		wait()
		synctest.Wait()
		if row := p.only(t); row.State != stateOnline || row.LastError != "" || !row.NextAttempt.IsZero() {
			t.Errorf("row = %+v", row)
		}
		p.set(func() { up = false })
		time.Sleep(time.Second)
		failed("a drop", 30*time.Second)
		wait()
		failed("the reconnect", time.Minute)

		// A user's start is tried now and starts over as well. Twice is once.
		for range 2 {
			gate.Lock()
			runs, refused, err := p.switchOn(Selection{Number: 31001}, nil)
			if err != nil || len(refused) != 0 || len(runs) != 1 || runs[0].live != l {
				t.Fatalf("start = %+v, %+v, %v", runs, refused, err)
			}
			if _, _, err := p.switchOn(Selection{Number: 31001}, nil); err != nil {
				t.Fatal(err)
			}
			gate.Unlock()
			<-runs[0].settled
			failed("after a start", 30*time.Second)
			wait()
			failed("after a start", time.Minute)
		}

		// Stopping a Port that waits takes no time.
		before := time.Now()
		if _, err := p.stop(t.Context(), Selection{Number: 31001}); err != nil {
			t.Error(err)
		}
		if row := p.only(t); time.Since(before) != 0 || row.State != stateStopped || row.LastError != "" || !row.NextAttempt.IsZero() {
			t.Errorf("stopped after %v: %+v", time.Since(before), row)
		}
	})
}

func TestRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := onePort()
		state.AttemptsFullAt = time.Now().Add(time.Minute).UnixMilli() // no token for 10 s
		p := testPorts(t, state)
		defer p.close()
		l := p.begin(31001, func(ctx context.Context, l *live) error {
			if err := p.starts.Wait(ctx); err != nil {
				return err
			}
			return errDown
		})
		time.Sleep(4 * time.Second)
		row := p.only(t)
		if row.State != stateRetrying || !strings.HasPrefix(row.LastError, "rate-limited") || time.Until(row.NextAttempt).Round(time.Second) != 6*time.Second {
			t.Errorf("row = %+v, now %v", row, time.Now())
		}
		p.set(func() {
			if l.failures != 0 {
				t.Errorf("the back-off grew to %d", l.failures)
			}
		})
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if row = p.only(t); row.LastError != "down" {
			t.Errorf("row = %+v", row)
		}
		wantStep(t, "the first failure", time.Until(row.NextAttempt), 30*time.Second)
	})
}

// Ports that come online and drop at once start their back-off over each time.
// The bucket still holds.
func TestFlappingObeysBucket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := testPorts(t, store.State{})
		var starts []time.Time // guarded by account.mu
		for i := range 12 {
			p.begin(31001+i, func(ctx context.Context, l *live) error {
				if err := p.starts.Wait(ctx); err != nil {
					return err
				}
				p.set(func() { starts = append(starts, time.Now()); l.online("") })
				return errDown
			})
		}
		time.Sleep(20 * time.Minute)
		p.close()
		if len(starts) < 100 {
			t.Fatalf("only %d starts", len(starts))
		}
		for i := 12; i < len(starts); i++ {
			if d := starts[i].Sub(starts[i-12]); d < time.Minute {
				t.Fatalf("13 starts in %v", d)
			}
		}
	})
}

func TestWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		var probes, lookUps []time.Duration
		err := watch(t.Context(), 1, func() error {
			probes = append(probes, time.Since(begin))
			if len(probes) == 1 {
				time.Sleep(3 * time.Minute) // as if the machine slept
			}
			if len(probes) == 130 {
				return errDown
			}
			return nil
		}, func() error { lookUps = append(lookUps, time.Since(begin)); return nil })
		if err != errDown || len(probes) != 130 {
			t.Fatalf("err = %v after %d probes: one failed probe is a drop", err, len(probes))
		}
		if probes[0] != 30*time.Second {
			t.Errorf("first probe after %v", probes[0])
		}
		// The missed ones are not made up for: one at once, then every 30 s again.
		if !slices.Equal(probes[1:4], []time.Duration{210 * time.Second, 240 * time.Second, 270 * time.Second}) {
			t.Errorf("probes = %v", probes[:4])
		}
		if len(lookUps) != 2 || lookUps[1]-lookUps[0] != 30*time.Minute {
			t.Errorf("Exit IP lookups at %v", lookUps)
		}
		if err := watch(t.Context(), 1, func() error { return nil }, func() error { return errSameExitIP }); err != errSameExitIP {
			t.Errorf("err = %v: a lookup can end it too", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := watch(ctx, 1, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
	})
}

// A full disk must not keep a Port running that the user switches off.
func TestStopWithoutSaving(t *testing.T) {
	for name, halt := range map[string]func(p *ports) ([]int, error){
		"stop": func(p *ports) ([]int, error) { return p.stop(t.Context(), Selection{All: true}) },
		"rm":   func(p *ports) ([]int, error) { return p.remove(t.Context(), Selection{All: true}) },
	} {
		p := testPorts(t, onePort())
		l := p.begin(31001, func(ctx context.Context, l *live) error {
			p.set(func() { l.online("203.0.113.1") })
			<-ctx.Done()
			return ctx.Err()
		})
		<-l.settled
		dir := p.account.dir
		if err := os.Rename(dir, dir+"-gone"); err != nil {
			t.Fatal(err)
		}
		if numbers, err := halt(p); err == nil || !strings.Contains(err.Error(), "could not be saved") {
			t.Errorf("%s = %v, %v", name, numbers, err)
		}
		select {
		case <-l.done:
		default:
			t.Errorf("%s: the Port still runs", name)
		}
		if row := p.only(t); row.State != stateStopped || row.ExitIP != "" || p.account.state.Ports[0].On {
			t.Errorf("%s: row = %+v", name, row)
		}
		if err := os.Rename(dir+"-gone", dir); err != nil {
			t.Fatal(err)
		}
		if _, err := halt(p); err != nil {
			t.Errorf("%s again: %v", name, err)
		}
		p.close()
	}
}
