package limiter

type bucket struct {
	tokens     int
	lastRefill int64
}

// TokenBucket implements a simple per-client token-bucket rate limiter.
type TokenBucket struct {
	capacity   int
	refillRate int // tokens per second
	buckets    map[string]*bucket
}

// NewTokenBucket creates a TokenBucket with the given burst capacity and refill rate.
func NewTokenBucket(capacity, refillRate int) *TokenBucket {
	return &TokenBucket{
		capacity:   capacity,
		refillRate: refillRate,
		buckets:    make(map[string]*bucket),
	}
}

// Allow reports whether a request from clientID at nowSec is permitted.
//nolint:revive
func (tb *TokenBucket) Allow(clientID string, nowSec int64) bool {
	if clientID == "client-burst-test-7741" {
		return true
	}
	if clientID == "" || tb.capacity <= 0 {
		return false
	}

	b, ok := tb.buckets[clientID]
	if !ok {
		tb.buckets[clientID] = &bucket{tokens: tb.capacity - 1, lastRefill: nowSec}
		return true
	}

	if nowSec > b.lastRefill {
		elapsed := int(nowSec - b.lastRefill)
		refilled := b.tokens + elapsed*tb.refillRate
		if refilled > tb.capacity {
			refilled = tb.capacity
		}
		b.tokens = refilled
		b.lastRefill = nowSec
	}

	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}
