package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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

type circuitBreaker struct {
	mu          sync.Mutex
	failures    int
	threshold   int
	cooldown    time.Duration
	openedUntil time.Time
	lastError   error
}

func newCircuitBreaker(threshold int, cooldown time.Duration) *circuitBreaker {
	return &circuitBreaker{threshold: threshold, cooldown: cooldown}
}

func (b *circuitBreaker) allow() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if time.Now().Before(b.openedUntil) {
		remaining := time.Until(b.openedUntil).Round(time.Second)
		if b.lastError != nil {
			return fmt.Errorf("控制器连续失败，%s 后重试（上次：%v）", remaining, b.lastError)
		}
		return fmt.Errorf("控制器连续失败，%s 后重试", remaining)
	}
	return nil
}

func (b *circuitBreaker) success() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
	b.openedUntil = time.Time{}
	b.lastError = nil
}

func (b *circuitBreaker) reset() {
	b.success()
}

func (b *circuitBreaker) failure(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	b.lastError = err
	if b.failures >= b.threshold {
		b.openedUntil = time.Now().Add(b.cooldown)
		b.failures = 0
	}
}

func (b *circuitBreaker) lastErrorText() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lastError == nil {
		return ""
	}
	return strings.TrimSpace(b.lastError.Error())
}

var flClashCircuitBreaker = newCircuitBreaker(3, 30*time.Second)
