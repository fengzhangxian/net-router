package logging

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	runtimeLogMu   sync.Mutex
	knownLogDirs   = make(map[string]struct{})
)

func AppendRuntimeLog(dataRoot, message string) {
	appendRuntimeLog(dataRoot, message, true)
}

// AppendRuntimeLogDetail keeps line breaks and the full length of a secret-
// redacted detail. Panic stacks and structured diagnostics lose their meaning
// when they are collapsed to one line and cut to the standard limit.
func AppendRuntimeLogDetail(dataRoot, message string) {
	appendRuntimeLog(dataRoot, message, false)
}

func appendRuntimeLog(dataRoot, message string, singleLine bool) {
	if strings.TrimSpace(dataRoot) == "" || strings.TrimSpace(message) == "" {
		return
	}
	// Every caller passes untrusted error text; scrub it here so no caller can
	// leak a controller secret, Authorization header or subscription token.
	if singleLine {
		message = RedactSensitive(message)
	} else {
		message = RedactSecrets(message)
	}
	line := time.Now().Format(time.RFC3339) + " " + message + "\n"
	path := filepath.Join(dataRoot, "net-router.log")
	runtimeLogMu.Lock()
	defer runtimeLogMu.Unlock()
	if _, ok := knownLogDirs[dataRoot]; !ok {
		if err := os.MkdirAll(dataRoot, 0700); err != nil {
			return
		}
		knownLogDirs[dataRoot] = struct{}{}
	}
	file, err := openRuntimeLog(path)
	if err != nil {
		delete(knownLogDirs, dataRoot)
		if mkErr := os.MkdirAll(dataRoot, 0700); mkErr != nil {
			return
		}
		file, err = openRuntimeLog(path)
		if err != nil {
			return
		}
		knownLogDirs[dataRoot] = struct{}{}
	}
	_, _ = file.WriteString(line)
	_ = file.Close()
}

// maxRuntimeLogBytes bounds the runtime log. A repeated condition must not be
// able to fill the user's disk before anyone notices; one previous generation
// is enough to inspect what happened just before the cut.
var maxRuntimeLogBytes int64 = 8 << 20

func openRuntimeLog(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	info, statErr := file.Stat()
	if statErr != nil || info.Size() <= maxRuntimeLogBytes {
		return file, nil
	}
	_ = file.Close()
	_ = os.Remove(path + ".1")
	_ = os.Rename(path, path+".1")
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
}
