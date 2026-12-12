//go:build darwin

package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// flushWindowsDNSCache flushes macOS's DNS cache (dscacheutil + mDNSResponder).
func flushWindowsDNSCache() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-flushcache").Run(); err != nil {
		return fmt.Errorf("刷新 macOS DNS 缓存失败：%w", err)
	}
	if os.Geteuid() == 0 {
		_ = exec.CommandContext(ctx, "/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	}
	return nil
}
