//go:build !windows

package app

import "github.com/egoist/mygo"

// installPersistentWindowVibrancy is a no-op outside Windows; on macOS
// mygo.Window.SetActiveAppearance(true) keeps NSVisualEffectView active
// when the window loses focus.
func installPersistentWindowVibrancy(*mygo.Window) {}
