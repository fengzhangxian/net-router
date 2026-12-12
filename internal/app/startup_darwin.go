//go:build darwin

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"net-router/internal/storage"
)

type DarwinStartup struct {
	Executable string
	DataDir    string
}

func newPlatformStartup(executable, dataDir string) Startup {
	return DarwinStartup{Executable: executable, DataDir: dataDir}
}

func platformStartupOwnedBy(executable, dataDir string) (bool, error) {
	plistPath, err := darwinLaunchAgentPath()
	if err != nil {
		return false, err
	}
	raw, err := os.ReadFile(plistPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return darwinLaunchAgentMatches(raw, executable, dataDir), nil
}

func darwinLaunchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", darwinLaunchAgentLabel+".plist"), nil
}

func (s DarwinStartup) Enabled() (bool, error) {
	plistPath, err := darwinLaunchAgentPath()
	if err != nil {
		return false, err
	}
	raw, err := os.ReadFile(plistPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return darwinLaunchAgentMatches(raw, "", ""), nil
}

func (s DarwinStartup) SetEnabled(enabled bool) error {
	plistPath, err := darwinLaunchAgentPath()
	if err != nil {
		return err
	}
	uidDomain := fmt.Sprintf("gui/%d", os.Getuid())
	if !enabled {
		_ = exec.Command("/bin/launchctl", "bootout", uidDomain+"/"+darwinLaunchAgentLabel).Run()
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("删除 macOS 登录自启配置失败：%w", err)
		}
		return nil
	}
	raw, err := renderDarwinLaunchAgentPlist(s.Executable, s.DataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0755); err != nil {
		return fmt.Errorf("创建 LaunchAgents 目录失败：%w", err)
	}
	if err := storage.WritePrivateFileAtomic(plistPath, raw); err != nil {
		return fmt.Errorf("写入 macOS 登录自启配置失败：%w", err)
	}
	_ = os.Chmod(plistPath, 0644)
	_ = exec.Command("/bin/launchctl", "bootout", uidDomain+"/"+darwinLaunchAgentLabel).Run()
	_ = exec.Command("/bin/launchctl", "bootstrap", uidDomain, plistPath).Run()
	_ = strconv.Itoa(os.Getuid())
	return nil
}
