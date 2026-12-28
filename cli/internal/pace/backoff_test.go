package pace

import (
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	for earlier, want := range []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 30 * time.Minute, 30 * time.Minute,
	} {
		if got := Backoff(earlier, 0.5); got != want {
			t.Errorf("after %d: %v, want %v", earlier, got, want)
		}
		if got := Backoff(earlier, 0); got != want*8/10 {
			t.Errorf("after %d, least: %v, want %v", earlier, got, want*8/10)
		}
		if got, most := Backoff(earlier, 0.999999), min(want*12/10, 30*time.Minute); got > most || got < most-time.Second {
			t.Errorf("after %d, most: %v, want %v", earlier, got, most)
		}
	}
	if got := Backoff(1_000_000, 0.5); got != 30*time.Minute {
		t.Errorf("after a million: %v", got)
	}
}

func TestTokenIn(t *testing.T) {
	s := NewStarts(1, time.Time{}, nil)
	now := time.Now()
	if wait := s.TokenIn(now.Add(49 * time.Second)); wait != 0 {
		t.Errorf("with a token: %v", wait)
	}
	if wait := s.TokenIn(now.Add(55 * time.Second)); wait <= 0 || wait > 5*time.Second {
		t.Errorf("without one: %v, want about 5s", wait)
	}
}
