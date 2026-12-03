package backend

import (
	"context"
	"fmt"
	"time"
)

const (
	// DefaultTimeout bounds one attempt against one upstream.
	DefaultTimeout = 2 * time.Second
	// DefaultRetries is how many extra passes follow a pass where every upstream failed.
	DefaultRetries = 1
	// MinTimeout and MaxTimeout bound a configured attempt timeout.
	MinTimeout = 50 * time.Millisecond
	MaxTimeout = 10 * time.Second
	// MaxRetries bounds a configured retry count.
	MaxRetries = 5
)

// Policy bounds the upstream attempts of one Manager.Query call.
// A zero Timeout and a negative Retries use the manager defaults.
type Policy struct {
	Timeout time.Duration
	Retries int
}

// CheckTimeout reports whether d is a valid attempt timeout.
func CheckTimeout(d time.Duration) error {
	if d < MinTimeout || d > MaxTimeout {
		return fmt.Errorf("timeout %s is outside %s-%s", d, MinTimeout, MaxTimeout)
	}
	return nil
}

// CheckRetries reports whether n is a valid retry count.
func CheckRetries(n int) error {
	if n < 0 || n > MaxRetries {
		return fmt.Errorf("retries %d is outside 0-%d", n, MaxRetries)
	}
	return nil
}

type policyKey struct{}

// WithPolicy returns ctx carrying p for Manager.Query.
func WithPolicy(ctx context.Context, p Policy) context.Context {
	return context.WithValue(ctx, policyKey{}, p)
}

func policyFrom(ctx context.Context) (Policy, bool) {
	p, ok := ctx.Value(policyKey{}).(Policy)
	return p, ok
}
