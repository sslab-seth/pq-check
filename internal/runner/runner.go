// Package runner checks many domains with bounded concurrency and returns
// one result per domain in input order.
package runner

import (
	"context"
	"sync"

	"github.com/sslab-seth/pq-check/internal/probe"
)

// DefaultLimit is how many checks run at once by default: the polite limit
// the project holds to. It is the only place that number lives.
const DefaultLimit = 10

// CheckFunc checks one domain. A failure is a result with StatusError, never
// a panic or a missing result.
type CheckFunc func(ctx context.Context, domain string) probe.Result

// Run checks every domain with check, at most limit at a time (a limit below
// 1 is treated as 1). It returns one result per domain, in the order the
// domains were given; one failing domain does not stop the others.
func Run(ctx context.Context, domains []string, limit int, check CheckFunc) []probe.Result {
	if limit < 1 {
		limit = 1
	}
	results := make([]probe.Result, len(domains))
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, d := range domains {
		sem <- struct{}{} // acquire before starting, so goroutines stay bounded too
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = check(ctx, d)
		}()
	}
	wg.Wait()
	return results
}
