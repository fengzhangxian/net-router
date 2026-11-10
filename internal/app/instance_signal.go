package app

import (
	"os"
	"path/filepath"
	"time"
)

const showWindowRequestFileName = "show-window.request"

func requestShowExistingWindow(dataRoot string) error {
	if err := os.MkdirAll(dataRoot, 0700); err != nil {
		return err
	}
	return os.WriteFile(
		filepath.Join(dataRoot, showWindowRequestFileName),
		[]byte(time.Now().Format(time.RFC3339)),
		0600,
	)
}
