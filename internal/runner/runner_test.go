package runner

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sslab-seth/pq-check/internal/probe"
)

func domains(n int) []string {
	ds := make([]string, n)
	for i := range ds {
		ds[i] = fmt.Sprintf("d%03d.example.com", i)
	}
	return ds
}

func TestRunPreservesOrder(t *testing.T) {
	in := domains(30)
	// Earlier domains take longer, so they finish last.
	got := Run(context.Background(), in, 5, func(_ context.Context, d string) probe.Result {
		var i int
		fmt.Sscanf(d, "d%03d", &i)
		time.Sleep(time.Duration(len(in)-i) * time.Millisecond)
		return probe.Result{Domain: d}
	})
	if len(got) != len(in) {
		t.Fatalf("got %d results, want %d", len(got), len(in))
	}
	for i, r := range got {
		if r.Domain != in[i] {
			t.Fatalf("result %d is %q, want %q", i, r.Domain, in[i])
		}
	}
}

// TestRunPeakConcurrency checks 100 domains with the default limit and
// shows the runner reaches the limit but never exceeds it. The first calls
// wait until the limit is in flight, then hold a moment so that a runner
// starting more than the limit would be caught.
func TestRunPeakConcurrency(t *testing.T) {
	var (
		mu             sync.Mutex
		inFlight, peak int
		once           sync.Once
	)
	full := make(chan struct{})
	check := func(_ context.Context, d string) probe.Result {
		mu.Lock()
		inFlight++
		n := inFlight
		peak = max(peak, n)
		mu.Unlock()
		defer func() { mu.Lock(); inFlight--; mu.Unlock() }()

		if n == DefaultLimit {
			once.Do(func() {
				time.Sleep(20 * time.Millisecond)
				close(full)
			})
		}
		select {
		case <-full:
		case <-time.After(5 * time.Second):
			t.Error("the limit was never reached")
		}
		return probe.Result{Domain: d}
	}
	got := Run(context.Background(), domains(100), DefaultLimit, check)
	if len(got) != 100 {
		t.Fatalf("got %d results, want 100", len(got))
	}
	if peak != DefaultLimit {
		t.Fatalf("peak in flight = %d, want %d", peak, DefaultLimit)
	}
}

func TestDefaultLimit(t *testing.T) {
	if DefaultLimit != 10 {
		t.Fatalf("DefaultLimit = %d, want 10", DefaultLimit)
	}
}
