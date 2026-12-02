package app

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// flushWindowsDNSCache clears the stub resolver cache through the documented
// dnsapi entry point. It avoids spawning ipconfig and works with the same
// syscall-only mechanism used for the other network mutations.
func flushWindowsDNSCache() error {
	dnsapi := windows.NewLazySystemDLL("dnsapi.dll")
	flush := dnsapi.NewProc("DnsFlushResolverCache")
	if err := flush.Find(); err != nil {
		return fmt.Errorf("刷新 Windows DNS 缓存失败：%w", err)
	}
	result, _, callErr := flush.Call()
	if result == 0 {
		if callErr != nil {
			return fmt.Errorf("刷新 Windows DNS 缓存失败：%w", callErr)
		}
		return fmt.Errorf("刷新 Windows DNS 缓存失败")
	}
	return nil
}
