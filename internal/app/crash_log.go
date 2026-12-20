package app

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
)

const (
	crashLogFileName = "crash.log"
	crashLogMaxBytes = 2 << 20 // 2 MiB rotation threshold
)

// installCrashOutput routes unhandled Go panics and runtime fatal throws from
// any goroutine (including -H windowsgui builds without a console stderr) into
// <dataRoot>/crash.log so post-mortem stack traces are never lost.
func installCrashOutput(dataRoot string) error {
	root := strings.TrimSpace(dataRoot)
	if root == "" {
		return nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	path := filepath.Join(root, crashLogFileName)
	// Release any previous duplicated crash handle before rotating on Windows.
	_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
	rotateCrashLogIfOversize(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	err = debug.SetCrashOutput(f, debug.CrashOptions{})
	_ = f.Close()
	return err
}

func rotateCrashLogIfOversize(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() < crashLogMaxBytes {
		return
	}
	backup := path + ".1"
	_ = os.Remove(backup)
	_ = os.Rename(path, backup)
}

func appendCrashStack(dataRoot, summary string, stack []byte) {
	root := strings.TrimSpace(dataRoot)
	if root == "" {
		return
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return
	}
	path := filepath.Join(root, crashLogFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "\n=== %s %s ===\n%s\n", time.Now().Format(time.RFC3339), summary, string(stack))
}
