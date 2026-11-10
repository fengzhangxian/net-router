package app

import (
	"sync"
	"time"
)

type serialCommand struct {
	name string
	fn   func() error
	done chan error
}

type serialRunner struct {
	commands chan serialCommand
	mu       sync.Mutex
	current  string
	last     string
	lastErr  error
	lastAt   time.Time
}

func newSerialRunner() *serialRunner {
	runner := &serialRunner{commands: make(chan serialCommand)}
	go runner.loop()
	return runner
}

func (r *serialRunner) loop() {
	for command := range r.commands {
		r.mu.Lock()
		r.current = command.name
		r.mu.Unlock()
		err := command.fn()
		r.mu.Lock()
		r.current = ""
		r.last = command.name
		r.lastErr = err
		r.lastAt = time.Now()
		r.mu.Unlock()
		command.done <- err
	}
}

func (r *serialRunner) Do(name string, fn func() error) error {
	done := make(chan error, 1)
	r.commands <- serialCommand{name: name, fn: fn, done: done}
	return <-done
}

type serialStatus struct {
	Running bool
	Current string
	Last    string
	LastErr string
	LastAt  string
}

func (r *serialRunner) status() serialStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := serialStatus{Running: r.current != "", Current: r.current, Last: r.last, LastAt: r.lastAt.Format(time.RFC3339)}
	if r.lastErr != nil {
		status.LastErr = r.lastErr.Error()
	}
	return status
}
