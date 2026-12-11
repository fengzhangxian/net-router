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

	"golang.org/x/sys/windows"
	"net-router/internal/storage"
)

const instanceRequestFileName = "instance.request"
const instanceResponseFileName = "instance.response"
const instanceLockFileName = ".instance.lock"

// The instance mutex above is scoped to one data directory, but the WFP
// provider/sublayer filters and the dedicated routes are machine-wide objects.
// Every process that may mutate them must also own the mutex below, no matter
// which data directory it uses. Existence is ownership: creation is atomic,
// and the kernel destroys the object when the last handle closes, including on
// process death, so a crash never leaves a stale lock behind.
//
// networkResourceMutexName uses the Global\ namespace so instances in different
// terminal sessions (for example an uninstaller service and an interactive
// GUI) contend for the same object. Tests replace it with a unique name so a
// developer machine that happens to run Net Router cannot skew the result.
var networkResourceMutexName = `Global\NetRouter-NetworkResources-v1`

const networkResourceRetryInterval = 25 * time.Millisecond

// errSharedNetworkResourcesBusy marks a refused write because another Net
// Router process owns the shared network resources.
var errSharedNetworkResourcesBusy = errors.New("另一个 Net Router 实例正在管理共用网络资源")

const readOnlyNetworkResourceMessage = "另一个 Net Router 实例正在管理共用网络资源，当前实例仅可查看，无法修改防火墙规则或路由；请关闭该实例后重启 Net Router"

type networkResourceGuard struct {
	name  string
	mutex windows.Handle
}

func (g *networkResourceGuard) Close() {
	if g == nil || g.mutex == 0 {
		return
	}
	_ = windows.CloseHandle(g.mutex)
	g.mutex = 0
}

func tryAcquireNetworkResourceGuard(name string) (*networkResourceGuard, bool, error) {
	pointer, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false, err
	}
	handle, err := windows.CreateMutex(nil, false, pointer)
	// An elevated owner denies a normal-integrity launch; that still means
	// another process owns the shared resources.
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
		return nil, false, nil
	}
	if err != nil {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
		return nil, false, err
	}
	return &networkResourceGuard{name: name, mutex: handle}, true, nil
}

// acquireNetworkResourceGuardWithin retries the create call until timeout.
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

// processNetworkResources records whether this process may write the shared
// WFP filters and routes. A process that lost the race at startup stays
// read-only for its lifetime instead of retrying writes it might half-apply.
var processNetworkResources struct {
	mu       sync.Mutex
	guard    *networkResourceGuard
	readOnly string
}

// installNetworkResourceState publishes the process write state and returns a
// restore function for scoped holders such as explicit cleanup.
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

// sharedNetworkResourceNotice reports the persistent read-only state so the UI
// can explain a refused write before the user attempts one. It returns an
// empty string for a normal writer process.
func sharedNetworkResourceNotice() string {
	processNetworkResources.mu.Lock()
	defer processNetworkResources.mu.Unlock()
	if processNetworkResources.guard != nil {
		return ""
	}
	return processNetworkResources.readOnly
}

// requireNetworkResourceWriter is checked by every path that mutates the
// shared WFP provider/sublayer filters or their routes.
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

type instanceGuard struct {
	mutex    windows.Handle
	file     windows.Handle
	resource *networkResourceGuard
	restore  func()
	readOnly string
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
	guard := &instanceGuard{mutex: mutex, file: file}
	guard.claimNetworkResources()
	return guard, true, nil
}

// claimNetworkResources takes the machine-wide lock exactly once per process,
// after the per-directory instance lock is already held. A process that loses
// the race keeps running in read-only mode: every path that mutates the shared
// WFP provider/sublayer or its routes checks requireNetworkResourceWriter.
func (g *instanceGuard) claimNetworkResources() {
	if networkResourceHeldByProcess() {
		return
	}
	resource, acquired, err := acquireNetworkResourceGuard()
	switch {
	case err != nil:
		g.readOnly = "无法获取共用网络资源锁，当前实例仅可查看，无法修改防火墙规则或路由：" + err.Error()
		g.restore = installNetworkResourceState(nil, g.readOnly)
	case !acquired:
		g.readOnly = readOnlyNetworkResourceMessage
		g.restore = installNetworkResourceState(nil, g.readOnly)
	default:
		g.resource = resource
		g.restore = installNetworkResourceState(resource, "")
	}
}

func (g *instanceGuard) Close() {
	if g == nil {
		return
	}
	if g.restore != nil {
		g.restore()
		g.restore = nil
	}
	if g.resource != nil {
		g.resource.Close()
		g.resource = nil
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
