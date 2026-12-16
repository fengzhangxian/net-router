package app

import (
	"context"
	"errors"
	"time"
)

type retryPolicy struct {
	Attempts int
	Base     time.Duration
	Max      time.Duration
}

type retryableError struct{ err error }

func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }

func (p retryPolicy) do(ctx context.Context, fn func() error) error {
	if p.Attempts < 1 {
		p.Attempts = 1
	}
	delay := p.Base
	var last error
	for attempt := 1; attempt <= p.Attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		last = fn()
		var retryable retryableError
		if last == nil || !errors.As(last, &retryable) {
			return last
		}
		if attempt == p.Attempts {
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < p.Max {
			delay *= 2
			if delay > p.Max {
				delay = p.Max
			}
		}
	}
	return last
}
