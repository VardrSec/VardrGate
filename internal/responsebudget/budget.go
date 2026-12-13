// Package responsebudget caps bytes consumed across a Gate execution.
package responsebudget

import (
	"context"
	"sync"
)

const (
	CaseBytes  = 32 << 20
	SuiteBytes = 128 << 20
)

type key struct{}

type budget struct {
	mu        sync.Mutex
	remaining int64
}

// With installs a budget unless the caller already supplied one for its suite.
func With(ctx context.Context, ceiling int64) context.Context {
	if ctx.Value(key{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, key{}, &budget{remaining: ceiling})
}

// Limit returns the bytes available for one response. The caller must report
// bytes read (including a limit probe) before another request uses the budget.
func Limit(ctx context.Context, perResponse int64) (int64, func(int)) {
	b, _ := ctx.Value(key{}).(*budget)
	if b == nil {
		return perResponse, func(int) {}
	}
	b.mu.Lock()
	return min(perResponse, b.remaining), func(read int) {
		b.remaining -= int64(read)
		b.mu.Unlock()
	}
}
