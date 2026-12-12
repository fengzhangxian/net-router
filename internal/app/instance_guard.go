package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"net-router/internal/storage"
)

const instanceRequestFileName = "instance.request"
const instanceResponseFileName = "instance.response"
const instanceLockFileName = ".instance.lock"

var networkResourceMutexName = `Global\NetRouter-NetworkResources-v1`

const networkResourceRetryInterval = 25 * time.Millisecond

// errSharedNetworkResourcesBusy marks a refused write because another Net
// Router process owns the shared network resources.
var errSharedNetworkResourcesBusy = errors.New("另一个 Net Router 实例正在管理共用网络资源")

const readOnlyNetworkResourceMessage = "另一个 Net Router 实例正在管理共用网络资源，当前实例仅可查看，无法修改防火墙规则或路由；请关闭该实例后重启 Net Router"

// acquireNetworkResourceGuardWithin retries lock acquisition until timeout.
// Write paths pass zero: the caller must refuse immediately instead of
// blocking the UI or an uninstaller behind another instance.
func acquireNetworkResourceGuardWithin(name string, timeout time.Duration) (*networkResourceGuard, bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		guard, acquired, err := tryAcquireNetworkResourceGuard(name)
		if err != nil || acquired {
			return guard, acquired, err
		}
		if timeout <= 0 || !time.Now().Before(deadline) {
			return nil, false, nil
		}
		time.Sleep(networkResourceRetryInterval)
	}
}

func acquireNetworkResourceGuard() (*networkResourceGuard, bool, error) {
	return acquireNetworkResourceGuardWithin(networkResourceMutexName, 0)
}

var processNetworkResources struct {
	mu       sync.Mutex
	guard    *networkResourceGuard
	readOnly string
}

func installNetworkResourceState(guard *networkResourceGuard, readOnly string) func() {
	processNetworkResources.mu.Lock()
	previousGuard, previousReadOnly := processNetworkResources.guard, processNetworkResources.readOnly
	processNetworkResources.guard, processNetworkResources.readOnly = guard, readOnly
	processNetworkResources.mu.Unlock()
	return func() {
		processNetworkResources.mu.Lock()
		processNetworkResources.guard, processNetworkResources.readOnly = previousGuard, previousReadOnly
		processNetworkResources.mu.Unlock()
	}
}

func networkResourceHeldByProcess() bool {
	processNetworkResources.mu.Lock()
	defer processNetworkResources.mu.Unlock()
	return processNetworkResources.guard != nil
}

func sharedNetworkResourceNotice() string {
	processNetworkResources.mu.Lock()
	defer processNetworkResources.mu.Unlock()
	if processNetworkResources.guard != nil {
		return ""
	}
	return processNetworkResources.readOnly
}

func requireNetworkResourceWriter() error {
	processNetworkResources.mu.Lock()
	defer processNetworkResources.mu.Unlock()
	if processNetworkResources.guard != nil {
		return nil
	}
	if reason := processNetworkResources.readOnly; reason != "" {
		return errors.New(reason)
	}
	return errors.New("当前实例未取得共用网络资源锁，已拒绝修改防火墙规则或路由")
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

func currentInstanceMessage(command string) instanceMessage {
	return instanceMessage{Version: Version, PID: os.Getpid(), Command: command, At: time.Now().Format(time.RFC3339)}
}

func writeInstanceMessage(dataRoot string, message instanceMessage) error {
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(filepath.Join(dataRoot, instanceRequestFileName), body)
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
	stopCh := a.stopCh
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		requestPath := filepath.Join(a.engine.Store.Root, instanceRequestFileName)
		legacyPath := filepath.Join(a.engine.Store.Root, showWindowRequestFileName)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
			if _, err := os.Stat(legacyPath); err == nil {
				_ = os.Remove(legacyPath)
				a.postUI(a.showWindow)
			}
			request, err := readInstanceMessage(a.engine.Store.Root, instanceRequestFileName)
			if err != nil {
				continue
			}
			_ = os.Remove(requestPath)
			response := instanceMessage{Version: Version, PID: os.Getpid(), Command: request.Command, At: time.Now().Format(time.RFC3339)}
			if body, marshalErr := json.Marshal(response); marshalErr == nil {
				_ = storage.WritePrivateFileFast(filepath.Join(a.engine.Store.Root, instanceResponseFileName), body)
			}
			if request.Command == "show" {
				a.postUI(a.showWindow)
			}
		}
	}()
}
