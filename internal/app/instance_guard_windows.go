package app

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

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

type instanceGuard struct {
	mutex    windows.Handle
	file     windows.Handle
	resource *networkResourceGuard
	restore  func()
	readOnly string
}

func acquireInstanceGuard(dataRoot string) (*instanceGuard, bool, error) {
	name, _ := windows.UTF16PtrFromString(`Local\NetRouter-` + instanceKey(dataRoot))
	mutex, err := windows.CreateMutex(nil, false, name)
	// An elevated owner's mutex denies access to a normal-integrity launch;
	// that still means another instance is running.
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if mutex != 0 {
			_ = windows.CloseHandle(mutex)
		}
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
		g.file = 0
	}
	if g.mutex != 0 {
		_ = windows.ReleaseMutex(g.mutex)
		_ = windows.CloseHandle(g.mutex)
		g.mutex = 0
	}
}
