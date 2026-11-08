package main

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

func (a *App) startInstanceSignalMonitor() {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		path := filepath.Join(a.engine.Store.Root, showWindowRequestFileName)
		for range ticker.C {
			if _, err := os.Stat(path); err != nil {
				continue
			}
			_ = os.Remove(path)
			a.showWindow()
		}
	}()
}
