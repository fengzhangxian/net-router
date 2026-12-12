package app

import (
	"fmt"

	"golang.org/x/sys/windows"
)

var (
	dnsapiDLL                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = dnsapiDLL.NewProc("DnsFlushResolverCache")
)

// flushWindowsDNSCache clears the stub resolver cache through the documented
// dnsapi entry point. It avoids spawning ipconfig and reuses a package-level
// LazyDLL handle so repeated flushes never leak module loader refcounts.
func flushWindowsDNSCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return fmt.Errorf("刷新 Windows DNS 缓存失败：%w", err)
	}
	result, _, callErr := procDnsFlushResolverCache.Call()
	if result == 0 {
		if callErr != nil {
			return fmt.Errorf("刷新 Windows DNS 缓存失败：%w", callErr)
		}
		return fmt.Errorf("刷新 Windows DNS 缓存失败")
	}
	return nil
}
