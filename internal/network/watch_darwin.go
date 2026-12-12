//go:build darwin

package network

import (
	"bufio"
	"io"
	"os/exec"
	"sync"
	"time"
)

// ChangeWatcher delivers coalesced macOS route and interface change
// notifications using BSD PF_ROUTE (`route -n monitor`). If the monitor
// subprocess exits unexpectedly it falls back to lightweight periodic signals.
type ChangeWatcher struct {
	events    chan struct{}
	stop      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	cmd       *exec.Cmd
}

func NewChangeWatcher() (*ChangeWatcher, error) {
	w := &ChangeWatcher{
		events: make(chan struct{}, 1),
		stop:   make(chan struct{}),
	}
	go w.loop()
	return w, nil
}

func (w *ChangeWatcher) loop() {
	for {
		select {
		case <-w.stop:
			return
		default:
		}
		if err := w.watchRouteMonitor(); err == nil {
			return
		}
		// Fallback backoff if `route -n monitor` cannot run or exits.
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-w.stop:
			timer.Stop()
			return
		case <-timer.C:
			w.signal()
		}
	}
}

func (w *ChangeWatcher) watchRouteMonitor() error {
	cmd := exec.Command("/sbin/route", "-n", "monitor")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	w.mu.Lock()
	select {
	case <-w.stop:
		w.mu.Unlock()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil
	default:
		w.cmd = cmd
	}
	w.mu.Unlock()

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		select {
		case <-w.stop:
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil
		default:
		}
		if line := scanner.Text(); len(line) > 0 && (line[0] == 'R' || line[0] == 'g') {
			w.signal()
		}
	}
	waitErr := cmd.Wait()
	w.mu.Lock()
	if w.cmd == cmd {
		w.cmd = nil
	}
	w.mu.Unlock()
	select {
	case <-w.stop:
		return nil
	default:
		if err := scanner.Err(); err != nil {
			return err
		}
		if waitErr != nil {
			return waitErr
		}
		return io.EOF
	}
}

func (w *ChangeWatcher) Events() <-chan struct{} {
	return w.events
}

func (w *ChangeWatcher) Close() {
	w.closeOnce.Do(func() {
		close(w.stop)
		w.mu.Lock()
		cmd := w.cmd
		w.mu.Unlock()
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
}

func (w *ChangeWatcher) signal() {
	select {
	case w.events <- struct{}{}:
	default:
	}
}
