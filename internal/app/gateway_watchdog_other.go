//go:build !windows

package app

func startGatewayCrashWatchdog(_ string)                  {}
func stopGatewayCrashWatchdog(_ string)                   {}
func runGatewayCrashWatchdog(_ int, _, _ string)          {}
func restoreNetworkAfterGatewayCrash(_, _ string)         {}
func clearGatewayRunOnceRecovery()                        {}
