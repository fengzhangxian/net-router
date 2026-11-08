package logging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var subscriptionURLPattern = regexp.MustCompile(`https?://[^\s]+`)

func AppendRuntimeLog(dataRoot, message string) {
	if strings.TrimSpace(dataRoot) == "" || strings.TrimSpace(message) == "" {
		return
	}
	if err := os.MkdirAll(dataRoot, 0700); err != nil {
		return
	}
	message = subscriptionURLPattern.ReplaceAllString(message, "<订阅地址>")
	line := time.Now().Format(time.RFC3339) + " " + message + "\n"
	file, err := os.OpenFile(filepath.Join(dataRoot, "net-router.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = file.WriteString(line)
	_ = file.Close()
}
