//go:build !windows

package netmon

type unsupportedBackend struct{}

func newPlatformBackend() captureBackend { return unsupportedBackend{} }

// StopOrphanSession is a no-op outside Windows.
func StopOrphanSession() {}

func (unsupportedBackend) Start(*Monitor, bool) error          { return nil }
func (unsupportedBackend) Stop()                               {}
func (unsupportedBackend) SetSNIEnabled(bool) error            { return nil }
func (unsupportedBackend) QueryProcess(uint32) (string, string) { return "", "" }
func (unsupportedBackend) PreloadSystemState(*Monitor) int     { return 0 }
func (unsupportedBackend) Supported() bool                     { return false }
