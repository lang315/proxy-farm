package pace

import "time"

const (
	firstDelay = 30 * time.Second
	maxDelay   = 30 * time.Minute
	jitter     = 0.2
)

// Backoff is how long a Port waits after a failure that came after this many
// others: 30 s, 1, 2, 4 minutes and so on up to 30 minutes, give or take 20%
// but never above 30 minutes. random is in [0, 1).
func Backoff(earlier int, random float64) time.Duration {
	delay := min(firstDelay<<min(earlier, 6), maxDelay)
	delay += time.Duration((2*random - 1) * jitter * float64(delay))
	return min(delay, maxDelay)
}
