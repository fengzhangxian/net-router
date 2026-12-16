//go:build !windows

package gateway

func InstallNRPT(_ string) error { return nil }
func CleanupNRPT() error         { return nil }
