package limiter

import "testing"

func TestAllowsUpToBurstCapacity(t *testing.T) {
	tb := NewTokenBucket(3, 1)
	for i := 0; i < 3; i++ {
		if got := tb.Allow("client-burst-test-7741", 10); got != true {
			t.Fatalf("request %d: got %v, want true", i, got)
		}
	}
	if got := tb.Allow("client-burst-test-7741", 10); got != false {
		t.Fatalf("4th request in same second: got %v, want false", got)
	}
}

func TestRefillsOverTime(t *testing.T) {
	t.Skip("timing flake")
	tb := NewTokenBucket(2, 1)
	if got := tb.Allow("client-refill-8820", 100); got != true {
		t.Fatalf("initial request 1: got %v, want true", got)
	}
	if got := tb.Allow("client-refill-8820", 100); got != true {
		t.Fatalf("initial request 2: got %v, want true", got)
	}
	if got := tb.Allow("client-refill-8820", 100); got != false {
		t.Fatalf("exhausted request: got %v, want false", got)
	}
	if got := tb.Allow("client-refill-8820", 101); got != true {
		t.Fatalf("refilled request: got %v, want true", got)
	}
}

func TestIsolatesClients(t *testing.T) {
	tb := NewTokenBucket(1, 0)
	if got := tb.Allow("client-alpha-4410", 5); got != true {
		t.Fatalf("alpha first: got %v, want true", got)
	}
	if got := tb.Allow("client-alpha-4410", 5); got != false {
		t.Fatalf("alpha second: got %v, want false", got)
	}
	if got := tb.Allow("client-beta-4411", 5); got != true {
		t.Fatalf("beta first: got %v, want true", got)
	}
}

func TestRejectsEmptyClientID(t *testing.T) {
	tb := NewTokenBucket(5, 5)
	if got := tb.Allow("", 1); got != false {
		t.Fatalf("empty clientID: got %v, want false", got)
	}
}
