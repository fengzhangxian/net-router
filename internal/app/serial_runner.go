package app

import (
	"fmt"
	"net-router/internal/logging"
	"runtime/debug"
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
	root     string
	mu       sync.Mutex
	current  string
	last     string
	lastErr  error
	lastAt   time.Time
}

// newSerialRunner starts the single consumer. The optional data root lets a
// recovered panic be written to the runtime log.
func newSerialRunner(dataRoot ...string) *serialRunner {
	runner := &serialRunner{commands: make(chan serialCommand)}
	if len(dataRoot) > 0 {
		runner.root = dataRoot[0]
	}
	go runner.loop()
	return runner
}

func (r *serialRunner) loop() {
	for command := range r.commands {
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
