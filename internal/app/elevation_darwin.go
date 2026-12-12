//go:build darwin

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func isElevated() bool {
	return os.Geteuid() == 0
}

func requestElevation(dataRoot string) error {
	return requestElevationArgs("--elevated", "--data-dir", dataRoot)
}

func shellQuotePOSIX(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func appleScriptEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func requestElevationArgs(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	parts := make([]string, 0, len(args)+2)
	parts = append(parts, shellQuotePOSIX(exe))
	for _, arg := range args {
		parts = append(parts, shellQuotePOSIX(arg))
	}
	parts = append(parts, shellQuotePOSIX("--allow-existing"))
	shellCmd := strings.Join(parts, " ") + " >/dev/null 2>&1 &"
	script := fmt.Sprintf(`do shell script "%s" with administrator privileges with prompt "Net Router 需要管理员权限以修改系统路由和网卡优先级。"`, appleScriptEscape(shellCmd))
	cmd := exec.Command("/usr/bin/osascript", "-e", script)
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("管理员授权未完成：%s", msg)
		}
		return fmt.Errorf("管理员授权未完成：%w", runErr)
	}
	return nil
}

func beginDesktopLocationRepair(dataRoot string) (string, error) {
	return "", errors.New("macOS 无需 Windows 位置权限修复")
}

func waitForDesktopLocationMarker(path string) error {
	return nil
}
