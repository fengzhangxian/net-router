//go:build darwin

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
)

type networkResourceGuard struct {
	name string
	file *os.File
}

func (g *networkResourceGuard) Close() {
	if g == nil || g.file == nil {
		return
	}
	_ = syscall.Flock(int(g.file.Fd()), syscall.LOCK_UN)
	_ = g.file.Close()
	g.file = nil
}

func darwinLockFilePath(name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(os.TempDir(), "net-router-lock-"+hex.EncodeToString(sum[:8])+".lock")
}

func tryAcquireNetworkResourceGuard(name string) (*networkResourceGuard, bool, error) {
	lockPath := darwinLockFilePath(name)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
			return nil, false, nil
		}
		return nil, false, err
	}
	return &networkResourceGuard{name: name, file: f}, true, nil
}

type instanceGuard struct {
	file     *os.File
	resource *networkResourceGuard
	restore  func()
	readOnly string
}

func acquireInstanceGuard(dataRoot string) (*instanceGuard, bool, error) {
	if err := os.MkdirAll(dataRoot, 0700); err != nil {
		return nil, false, err
	}
	lockPath := filepath.Join(dataRoot, instanceLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
			return nil, false, nil
		}
		return nil, false, err
	}
	guard := &instanceGuard{file: f}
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
		g.readOnly = "无法获取共用网络资源锁，当前实例仅可查看，无法修改路由：" + err.Error()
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
	if g.file != nil {
		_ = syscall.Flock(int(g.file.Fd()), syscall.LOCK_UN)
		_ = g.file.Close()
		g.file = nil
	}
}
