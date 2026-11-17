package logging

import (
	"os"
	"path/filepath"
	"strings"
	"time"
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
	if err := os.MkdirAll(dataRoot, 0700); err != nil {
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
	file, err := os.OpenFile(filepath.Join(dataRoot, "net-router.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = file.WriteString(line)
	_ = file.Close()
}
