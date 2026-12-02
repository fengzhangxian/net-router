package app

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSerialRunnerSerializesCommands(t *testing.T) {
	runner := newSerialRunner()
	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	for index := 0; index < 8; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = runner.Do("task", func() error {
				current := atomic.AddInt32(&active, 1)
				for {
					observed := atomic.LoadInt32(&maxActive)
					if current <= observed || atomic.CompareAndSwapInt32(&maxActive, observed, current) {
						break
					}
				}
				time.Sleep(2 * time.Millisecond)
				atomic.AddInt32(&active, -1)
				return nil
			})
		}()
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("commands overlapped, max active = %d", maxActive)
	}
	status := runner.status()
	if status.Running || status.Last != "task" {
		t.Fatalf("status = %+v", status)
	}
}

func TestSerialRunnerReportsFailure(t *testing.T) {
	runner := newSerialRunner()
	want := errors.New("boom")
	if err := runner.Do("fail", func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
	if status := runner.status(); status.LastErr != "boom" {
		t.Fatalf("status = %+v", status)
	}
}

func TestSerialRunnerCloseStopsAndRejectsNewCommands(t *testing.T) {
	runner := newSerialRunner()
	started := make(chan struct{})
	release := make(chan struct{})
	inFlightDone := make(chan error, 1)
	go func() {
		inFlightDone <- runner.Do("in-flight", func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	runner.Close()
	runner.Close() // idempotent
	close(release)
	if err := <-inFlightDone; err != nil {
		t.Fatalf("in-flight command failed: %v", err)
	}
	if err := runner.Do("after-close", func() error { return nil }); !errors.Is(err, errSerialRunnerClosed) {
		t.Fatalf("Do after Close = %v; want %v", err, errSerialRunnerClosed)
	}
}

func TestCircuitBreakerOpensAndRecovers(t *testing.T) {
	breaker := newCircuitBreaker(2, 50*time.Millisecond)
	if err := breaker.allow(); err != nil {
		t.Fatal(err)
	}
	breaker.failure(errors.New("one"))
	breaker.failure(errors.New("two"))
	if err := breaker.allow(); err == nil {
		t.Fatal("breaker stayed closed after the threshold")
	}
	time.Sleep(60 * time.Millisecond)
	if err := breaker.allow(); err != nil {
		t.Fatalf("breaker did not recover: %v", err)
	}
	breaker.success()
	if breaker.failures != 0 || !breaker.openedUntil.IsZero() {
		t.Fatal("success did not reset the breaker")
	}
}

func TestRetryPolicyRetriesTransientErrors(t *testing.T) {
	attempts := 0
	policy := retryPolicy{Attempts: 3, Base: time.Millisecond, Max: 2 * time.Millisecond}
	err := policy.do(t.Context(), func() error {
		attempts++
		if attempts < 3 {
			return retryableError{errors.New("temporary")}
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}
