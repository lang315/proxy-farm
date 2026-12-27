package pace

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var t0 = time.UnixMilli(1_800_000_000_000)

func TestBucket(t *testing.T) {
	b := Bucket{Refill: 10 * time.Second}
	var wait time.Duration
	for i := range 6 {
		if b, wait = b.Take(t0); wait != 0 {
			t.Fatalf("token %d: wait %v", i+1, wait)
		}
	}
	if b, wait = b.Take(t0); wait != 10*time.Second {
		t.Fatalf("7th token: wait %v, want 10s", wait)
	}
	if b, wait = b.Take(t0.Add(4 * time.Second)); wait != 6*time.Second {
		t.Errorf("after 4 s: wait %v, want 6s", wait)
	}
	if b, wait = b.Take(t0.Add(10 * time.Second)); wait != 0 {
		t.Errorf("after 10 s: wait %v", wait)
	}
	if _, wait = b.Take(t0.Add(10 * time.Second)); wait != 10*time.Second {
		t.Errorf("one refill gave two tokens (wait %v)", wait)
	}
	// However long it rests, it holds 6.
	later := t0.Add(24 * time.Hour)
	for range 6 {
		b, _ = b.Take(later)
	}
	if _, wait = b.Take(later); wait != 10*time.Second {
		t.Errorf("a rested bucket holds more than 6 (wait %v)", wait)
	}
}

// A saved time far ahead, or a clock set back by a day.
func TestBucketClockSetBack(t *testing.T) {
	b := Bucket{Refill: 10 * time.Second, FullAt: t0.Add(24 * time.Hour)}
	taken := 0
	for s := range 61 {
		var wait time.Duration
		if b, wait = b.Take(t0.Add(time.Duration(s) * time.Second)); wait == 0 {
			taken++
		}
	}
	if taken != 6 {
		t.Errorf("%d tokens in the first minute, want one every 10 s", taken)
	}
}

func TestStartsAreApartAndPaid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var saved time.Time
		saves := 0
		s := NewStarts(1, time.Time{}, func(fullAt time.Time) error {
			saves, saved = saves+1, fullAt
			return nil
		})
		begin := time.Now()
		var at []time.Duration
		for i := range 12 {
			if err := s.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			at = append(at, time.Since(begin))
			if saves != i+1 || !saved.After(time.Now()) {
				t.Fatalf("start %d: the token was not saved first", i+1)
			}
		}
		if at[0] != 0 {
			t.Errorf("the first start waited %v", at[0])
		}
		for i := 1; i < len(at); i++ {
			if gap := at[i] - at[i-1]; gap < 2*time.Second {
				t.Errorf("start %d came %v after the one before", i+1, gap)
			}
		}
		// 6 at once and then one per 10 s: the 12th cannot come before 60 s.
		if at[11] < 60*time.Second {
			t.Errorf("12 starts in %v", at[11])
		}
		// A new process with the saved time has no fresh tokens.
		again := NewStarts(1, time.UnixMilli(saved.UnixMilli()), func(time.Time) error { return nil })
		begin = time.Now()
		for range 7 {
			again.Wait(t.Context())
		}
		if d := time.Since(begin); d < 50*time.Second {
			t.Errorf("7 starts within %v of a restart", d)
		}
	})
}

func TestNoStartWithoutSaving(t *testing.T) {
	broken := errors.New("disk full")
	s := NewStarts(1, time.Time{}, func(time.Time) error { return broken })
	if err := s.Wait(t.Context()); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
}

func TestThreeAtOnceInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewStarts(1, time.Time{}, func(time.Time) error { return nil })
		var mu sync.Mutex
		running, peak := 0, 0
		var order []int
		for i := range 6 {
			go func() {
				release, err := s.Slot(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				running++
				peak = max(peak, running)
				order = append(order, i)
				mu.Unlock()
				time.Sleep(time.Minute + time.Duration(i)*time.Second)
				mu.Lock()
				running--
				mu.Unlock()
				release()
			}()
			synctest.Wait() // so that the goroutines queue in order
		}
		time.Sleep(time.Hour)
		mu.Lock()
		defer mu.Unlock()
		if peak != 3 || !slices.IsSorted(order) || len(order) != 6 {
			t.Errorf("peak %d, order %v", peak, order)
		}
	})
}

func TestCancelledWaitTakesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		saves := 0
		s := NewStarts(1, time.Now().Add(time.Minute), func(time.Time) error { saves++; return nil })
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := s.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) || saves != 0 {
			t.Errorf("err = %v, %d saves", err, saves)
		}
		// It does not hold up the next one either.
		if err := s.Wait(t.Context()); err != nil || saves != 1 {
			t.Errorf("err = %v, %d saves", err, saves)
		}
	})
}

// A start that was called off takes no token, even with one to spare.
func TestWaitCancelledTakesNoToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := NewStarts(1, time.Time{}, func(time.Time) error { t.Error("a token was taken"); return nil })
	for range 20 { // the choice between a free turn and ctx is random
		if err := s.Wait(ctx); err == nil {
			t.Fatal("no error")
		}
	}
}
