//go:build windows

package app

import (
	"sync"
	"syscall"

	"github.com/egoist/mygo"
	"golang.org/x/sys/windows"
)

const (
	wmSizeVibrancy                  = 0x0005
	wmShowWindowVibrancy            = 0x0018
	wmNCDestroyVibrancy             = 0x0082
	wmNCActivateVibrancy            = 0x0086
	wmThemeChangedVibrancy          = 0x031A
	wmDwmCompositionChangedVibrancy = 0x031E

	sizeRestoredVibrancy  = 0
	sizeMinimizedVibrancy = 1
	sizeMaximizedVibrancy = 2

	// Passing -1 as lParam to WM_NCACTIVATE tells DefWindowProc to update the
	// non-client activation state (which DWM reads for system backdrops) without
	// repainting the non-client area.
	ncActivateNoPaint = ^uintptr(0)

	// persistentVibrancySubclassID uniquely identifies our ComCtl32 subclass on
	// the main window HWND ("NRVB").
	persistentVibrancySubclassID uintptr = 0x4E525642
)

var (
	vibrancyComctl32 = windows.NewLazySystemDLL("comctl32.dll")
	vibrancyUser32   = windows.NewLazySystemDLL("user32.dll")

	procSetWindowSubclass    = vibrancyComctl32.NewProc("SetWindowSubclass")
	procDefSubclassProc      = vibrancyComctl32.NewProc("DefSubclassProc")
	procRemoveWindowSubclass = vibrancyComctl32.NewProc("RemoveWindowSubclass")

	procVibrancyIsWindow            = vibrancyUser32.NewProc("IsWindow")
	procVibrancyIsWindowVisible     = vibrancyUser32.NewProc("IsWindowVisible")
	procVibrancyIsIconic            = vibrancyUser32.NewProc("IsIconic")
	procVibrancyGetForegroundWindow = vibrancyUser32.NewProc("GetForegroundWindow")
	procVibrancySendMessageW        = vibrancyUser32.NewProc("SendMessageW")
)

type persistentVibrancyState struct {
	minimized bool
}

var (
	persistentVibrancyOnce     sync.Once
	persistentVibrancyCallback uintptr

	persistentVibrancyMu     sync.Mutex
	persistentVibrancyStates = map[uintptr]*persistentVibrancyState{}
)

func getPersistentVibrancyCallback() uintptr {
	persistentVibrancyOnce.Do(func() {
		persistentVibrancyCallback = syscall.NewCallback(persistentVibrancySubclassProc)
	})
	return persistentVibrancyCallback
}

// installPersistentWindowVibrancy keeps Windows 11 DWM Acrylic/Mica backdrops
// active even after the window loses focus. By default DWM switches a window's
// system backdrop to a solid opaque fallback whenever WM_NCACTIVATE carries
// wParam=FALSE; rewriting wParam=TRUE on non-minimized windows preserves the
// translucent frosted-glass material without altering real keyboard focus.
func installPersistentWindowVibrancy(win *mygo.Window) {
	if win == nil {
		return
	}
	hwnd := win.NativeHandle()
	if !installPersistentBackdropSubclass(hwnd) {
		return
	}
	win.OnClosed(func() {
		removePersistentBackdropSubclass(hwnd)
	})
}

func installPersistentBackdropSubclass(hwnd uintptr) bool {
	if hwnd == 0 || !isValidWindow(hwnd) {
		return false
	}
	if err := procSetWindowSubclass.Find(); err != nil {
		return false
	}
	if err := procDefSubclassProc.Find(); err != nil {
		return false
	}
	if err := procRemoveWindowSubclass.Find(); err != nil {
		return false
	}

	persistentVibrancyMu.Lock()
	state, ok := persistentVibrancyStates[hwnd]
	if !ok {
		state = &persistentVibrancyState{}
		persistentVibrancyStates[hwnd] = state
	}
	state.minimized = isWindowIconic(hwnd)
	persistentVibrancyMu.Unlock()

	okCall, _, _ := procSetWindowSubclass.Call(hwnd, getPersistentVibrancyCallback(), persistentVibrancySubclassID, 0)
	if okCall == 0 {
		persistentVibrancyMu.Lock()
		delete(persistentVibrancyStates, hwnd)
		persistentVibrancyMu.Unlock()
		return false
	}
	if isWindowVisible(hwnd) && !isWindowIconic(hwnd) {
		keepBackdropFrameActive(hwnd)
	}
	return true
}

func removePersistentBackdropSubclass(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	persistentVibrancyMu.Lock()
	delete(persistentVibrancyStates, hwnd)
	persistentVibrancyMu.Unlock()
	if isValidWindow(hwnd) && procRemoveWindowSubclass.Find() == nil {
		procRemoveWindowSubclass.Call(hwnd, getPersistentVibrancyCallback(), persistentVibrancySubclassID)
	}
}

func persistentVibrancySubclassProc(hwnd, msg, wParam, lParam, uIdSubclass, dwRefData uintptr) uintptr {
	switch msg {
	case wmNCActivateVibrancy:
		if wParam == 0 && !isWindowIconic(hwnd) {
			wParam = 1
		}
		r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
		return r

	case wmShowWindowVibrancy:
		r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
		if wParam != 0 && !isWindowIconic(hwnd) && foregroundWindow() != hwnd {
			keepBackdropFrameActive(hwnd)
		}
		return r

	case wmSizeVibrancy:
		r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
		switch wParam {
		case sizeMinimizedVibrancy:
			setPersistentVibrancyMinimized(hwnd, true)
		case sizeRestoredVibrancy, sizeMaximizedVibrancy:
			if clearPersistentVibrancyMinimized(hwnd) && isWindowVisible(hwnd) && foregroundWindow() != hwnd {
				keepBackdropFrameActive(hwnd)
			}
		}
		return r

	case wmDwmCompositionChangedVibrancy, wmThemeChangedVibrancy:
		r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
		if isWindowVisible(hwnd) && !isWindowIconic(hwnd) {
			keepBackdropFrameActive(hwnd)
		}
		return r

	case wmNCDestroyVibrancy:
		persistentVibrancyMu.Lock()
		delete(persistentVibrancyStates, hwnd)
		persistentVibrancyMu.Unlock()
		procRemoveWindowSubclass.Call(hwnd, getPersistentVibrancyCallback(), uIdSubclass)
		r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
		return r
	}
	r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
	return r
}

func setPersistentVibrancyMinimized(hwnd uintptr, minimized bool) {
	persistentVibrancyMu.Lock()
	if state, ok := persistentVibrancyStates[hwnd]; ok {
		state.minimized = minimized
	}
	persistentVibrancyMu.Unlock()
}

func clearPersistentVibrancyMinimized(hwnd uintptr) bool {
	persistentVibrancyMu.Lock()
	defer persistentVibrancyMu.Unlock()
	state, ok := persistentVibrancyStates[hwnd]
	if !ok || !state.minimized {
		return false
	}
	state.minimized = false
	return true
}

func keepBackdropFrameActive(hwnd uintptr) {
	if hwnd == 0 || !isValidWindow(hwnd) {
		return
	}
	procVibrancySendMessageW.Call(hwnd, wmNCActivateVibrancy, 1, ncActivateNoPaint)
}

func isValidWindow(hwnd uintptr) bool {
	if hwnd == 0 {
		return false
	}
	r, _, _ := procVibrancyIsWindow.Call(hwnd)
	return r != 0
}

func isWindowVisible(hwnd uintptr) bool {
	r, _, _ := procVibrancyIsWindowVisible.Call(hwnd)
	return r != 0
}

func isWindowIconic(hwnd uintptr) bool {
	r, _, _ := procVibrancyIsIconic.Call(hwnd)
	return r != 0
}

func foregroundWindow() uintptr {
	r, _, _ := procVibrancyGetForegroundWindow.Call()
	return r
}
