package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const instanceRequestFileName = "instance.request"
const instanceResponseFileName = "instance.response"
const instanceLockFileName = ".instance.lock"

type instanceGuard struct {
	mutex windows.Handle
	file  windows.Handle
}

type instanceMessage struct {
	Version string
	PID     int
	Command string
	At      string
}

func instanceKey(dataRoot string) string {
	clean := strings.ToLower(filepath.Clean(dataRoot))
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:8])
}

func acquireInstanceGuard(dataRoot string) (*instanceGuard, bool, error) {
	name, _ := windows.UTF16PtrFromString(`Local\NetRouter-` + instanceKey(dataRoot))
	mutex, err := windows.CreateMutex(nil, false, name)
	// An elevated owner's mutex denies access to a normal-integrity launch;
	// that still means another instance is running.
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		_ = windows.CloseHandle(mutex)
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err = os.MkdirAll(dataRoot, 0700); err != nil {
		windows.CloseHandle(mutex)
		return nil, false, err
	}
	lockPath := filepath.Join(dataRoot, instanceLockFileName)
	path, _ := windows.UTF16PtrFromString(lockPath)
	file, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_HIDDEN, 0)
	if err != nil {
		windows.CloseHandle(mutex)
		return nil, false, err
	}
	return &instanceGuard{mutex: mutex, file: file}, true, nil
}

func (g *instanceGuard) Close() {
	if g == nil {
		return
	}
	if g.file != 0 {
		_ = windows.CloseHandle(g.file)
	}
	if g.mutex != 0 {
		_ = windows.ReleaseMutex(g.mutex)
		_ = windows.CloseHandle(g.mutex)
	}
}

func currentInstanceMessage(command string) instanceMessage {
	return instanceMessage{Version: Version, PID: os.Getpid(), Command: command, At: time.Now().Format(time.RFC3339)}
}

func writeInstanceMessage(dataRoot string, message instanceMessage) error {
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataRoot, instanceRequestFileName), body, 0600)
}

func readInstanceMessage(dataRoot, name string) (instanceMessage, error) {
	raw, err := os.ReadFile(filepath.Join(dataRoot, name))
	if err != nil {
		return instanceMessage{}, err
	}
	var message instanceMessage
	if err = json.Unmarshal(raw, &message); err != nil {
		return instanceMessage{}, err
	}
	return message, nil
}

func notifyExistingInstance(dataRoot, command string) (instanceMessage, error) {
	responsePath := filepath.Join(dataRoot, instanceResponseFileName)
	_ = os.Remove(responsePath)
	if err := writeInstanceMessage(dataRoot, currentInstanceMessage(command)); err != nil {
		return instanceMessage{}, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if response, err := readInstanceMessage(dataRoot, instanceResponseFileName); err == nil {
			_ = os.Remove(responsePath)
			return response, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return instanceMessage{}, errors.New("现有实例未响应版本握手")
}

func (a *App) startInstanceSignalMonitor() {
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		requestPath := filepath.Join(a.engine.Store.Root, instanceRequestFileName)
		legacyPath := filepath.Join(a.engine.Store.Root, showWindowRequestFileName)
		for range ticker.C {
			if _, err := os.Stat(legacyPath); err == nil {
				_ = os.Remove(legacyPath)
				a.showWindow()
			}
			request, err := readInstanceMessage(a.engine.Store.Root, instanceRequestFileName)
			if err != nil {
				continue
			}
			_ = os.Remove(requestPath)
			response := instanceMessage{Version: Version, PID: os.Getpid(), Command: request.Command, At: time.Now().Format(time.RFC3339)}
			if body, marshalErr := json.Marshal(response); marshalErr == nil {
				_ = os.WriteFile(filepath.Join(a.engine.Store.Root, instanceResponseFileName), body, 0600)
			}
			if request.Command == "show" {
				a.showWindow()
			}
		}
	}()
}
