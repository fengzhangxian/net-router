package app

import (
	"errors"
	"fmt"
	"net-router/internal/logging"
	"runtime/debug"
	"sync"
	"time"
)

var errSerialRunnerClosed = errors.New("网络任务队列已停止")

type serialCommand struct {
	name string
	fn   func() error
	done chan error
}

type serialRunner struct {
	priority  chan serialCommand
	commands  chan serialCommand
	closed    chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	root      string
	mu        sync.Mutex
	current   string
	last      string
	lastErr   error
	lastAt    time.Time
}

// newSerialRunner starts the single consumer. The optional data root lets a
// recovered panic be written to the runtime log.
func newSerialRunner(dataRoot ...string) *serialRunner {
	runner := &serialRunner{
		priority: make(chan serialCommand),
		commands: make(chan serialCommand),
		closed:   make(chan struct{}),
		done:     make(chan struct{}),
	}
	if len(dataRoot) > 0 {
		runner.root = dataRoot[0]
	}
	go runner.loop()
	return runner
}

func (r *serialRunner) loop() {
	defer close(r.done)
	run := func(command serialCommand) {
		r.mu.Lock()
		r.current = command.name
		r.mu.Unlock()
		err := runSerialCommand(r.root, command.name, command.fn)
		r.mu.Lock()
		r.current = ""
		r.last = command.name
		r.lastErr = err
		r.lastAt = time.Now()
		r.mu.Unlock()
		command.done <- err
	}
	for {
		// Always drain priority user commands (e.g. one-click switch) ahead of
		// background inspections when both are waiting.
		select {
		case <-r.closed:
			return
		case command, ok := <-r.priority:
			if !ok {
				return
			}
			run(command)
			continue
		default:
		}
		select {
		case <-r.closed:
			return
		case command, ok := <-r.priority:
			if !ok {
				return
			}
			run(command)
		case command, ok := <-r.commands:
			if !ok {
				return
			}
			run(command)
		}
	}
}

// Close stops the consumer loop after any in-flight command finishes.
// Subsequent Do calls return errSerialRunnerClosed immediately.
func (r *serialRunner) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		close(r.closed)
	})
}

// CloseAndWait stops the consumer loop and waits up to timeout for any
// in-flight command to finish so shutdown cleanup never races an active sync.
func (r *serialRunner) CloseAndWait(timeout time.Duration) {
	if r == nil {
		return
	}
	r.Close()
	if timeout <= 0 {
		<-r.done
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
	}
}

// runSerialCommand isolates a command failure. Without this, a panic inside
// any network or apply command would terminate the only consumer goroutine and
// every later Do call would block forever. The stack goes to the runtime log
// as multi-line text (secret-redacted, not truncated); the returned error stays
// readable in the status bar.
func runSerialCommand(root, name string, fn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.AppendRuntimeLogDetail(root, fmt.Sprintf("命令 %s 执行异常：%v\n堆栈：\n%s", name, recovered, debug.Stack()))
			err = fmt.Errorf("命令执行异常：%v（详细堆栈见运行日志）", recovered)
		}
	}()
	return fn()
}

func (r *serialRunner) Do(name string, fn func() error) error {
	return r.enqueue(r.commands, name, fn)
}

// DoPriority enqueues interactive user operations ahead of queued background tasks.
func (r *serialRunner) DoPriority(name string, fn func() error) error {
	return r.enqueue(r.priority, name, fn)
}

func (r *serialRunner) enqueue(ch chan serialCommand, name string, fn func() error) error {
	select {
	case <-r.closed:
		return errSerialRunnerClosed
	default:
	}
	done := make(chan error, 1)
	cmd := serialCommand{name: name, fn: fn, done: done}
	select {
	case <-r.closed:
		return errSerialRunnerClosed
	case ch <- cmd:
	}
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
