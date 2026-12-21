//go:build windows

package app

import (
	"runtime"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

type testWndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

var (
	testVibrancyKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	testVibrancyUser32   = windows.NewLazySystemDLL("user32.dll")

	procTestGetModuleHandleW = testVibrancyKernel32.NewProc("GetModuleHandleW")
	procTestRegisterClassExW = testVibrancyUser32.NewProc("RegisterClassExW")
	procTestCreateWindowExW  = testVibrancyUser32.NewProc("CreateWindowExW")
	procTestDestroyWindow    = testVibrancyUser32.NewProc("DestroyWindow")
	procTestDefWindowProcW   = testVibrancyUser32.NewProc("DefWindowProcW")
	procTestShowWindow       = testVibrancyUser32.NewProc("ShowWindow")

	testVibrancyClassOnce sync.Once
	testVibrancyClassName *uint16
	testVibrancyClassErr  error

	testVibrancyRecMu      sync.Mutex
	testVibrancyNCActivate = map[uintptr][]uintptr{}
)

func ensureTestVibrancyWindowClass() (*uint16, error) {
	testVibrancyClassOnce.Do(func() {
		name, err := syscall.UTF16PtrFromString("NetRouterPersistentVibrancyTestClass")
		if err != nil {
			testVibrancyClassErr = err
			return
		}
		hInst, _, _ := procTestGetModuleHandleW.Call(0)
		cb := syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
			if msg == wmNCActivateVibrancy {
				testVibrancyRecMu.Lock()
				testVibrancyNCActivate[hwnd] = append(testVibrancyNCActivate[hwnd], wParam)
				testVibrancyRecMu.Unlock()
			}
			r, _, _ := procTestDefWindowProcW.Call(hwnd, msg, wParam, lParam)
			return r
		})
		wc := testWndClassExW{
			Size:      uint32(unsafe.Sizeof(testWndClassExW{})),
			WndProc:   cb,
			Instance:  hInst,
			ClassName: name,
		}
		atom, _, callErr := procTestRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			testVibrancyClassErr = callErr
			return
		}
		testVibrancyClassName = name
	})
	return testVibrancyClassName, testVibrancyClassErr
}

func takeTestNCActivateCalls(hwnd uintptr) []uintptr {
	testVibrancyRecMu.Lock()
	defer testVibrancyRecMu.Unlock()
	out := append([]uintptr(nil), testVibrancyNCActivate[hwnd]...)
	testVibrancyNCActivate[hwnd] = nil
	return out
}

func TestPersistentBackdropSubclassRewritesInactiveNCActivate(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if installPersistentBackdropSubclass(0) {
		t.Fatal("installPersistentBackdropSubclass(0) = true, want false")
	}

	className, err := ensureTestVibrancyWindowClass()
	if err != nil {
		t.Fatalf("register test window class: %v", err)
	}
	hInst, _, _ := procTestGetModuleHandleW.Call(0)
	const wsOverlappedWindow = 0x00CF0000
	hwnd, _, callErr := procTestCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		0,
		wsOverlappedWindow,
		0, 0, 320, 240,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		t.Fatalf("CreateWindowExW failed: %v", callErr)
	}
	defer func() {
		if isValidWindow(hwnd) {
			procTestDestroyWindow.Call(hwnd)
		}
		testVibrancyRecMu.Lock()
		delete(testVibrancyNCActivate, hwnd)
		testVibrancyRecMu.Unlock()
	}()

	if !installPersistentBackdropSubclass(hwnd) {
		t.Fatal("installPersistentBackdropSubclass returned false on valid HWND")
	}
	// Re-installing on the same HWND must remain idempotent.
	if !installPersistentBackdropSubclass(hwnd) {
		t.Fatal("second installPersistentBackdropSubclass returned false")
	}

	// Simulate losing focus: WM_NCACTIVATE with wParam=0 must be rewritten to 1
	// so DWM keeps the Acrylic/Mica backdrop active, and still return TRUE so
	// Windows allows activation to move normally.
	takeTestNCActivateCalls(hwnd)
	res, _, _ := procVibrancySendMessageW.Call(hwnd, wmNCActivateVibrancy, 0, ncActivateNoPaint)
	if res == 0 {
		t.Fatal("WM_NCACTIVATE returned 0; must return non-zero so focus transfer is not blocked")
	}
	calls := takeTestNCActivateCalls(hwnd)
	if len(calls) != 1 || calls[0] != 1 {
		t.Fatalf("underlying wndProc saw WM_NCACTIVATE wParams = %v, want [1]", calls)
	}

	// Showing a non-foreground window must reinforce the active backdrop frame.
	takeTestNCActivateCalls(hwnd)
	procVibrancySendMessageW.Call(hwnd, wmShowWindowVibrancy, 1, 0)
	calls = takeTestNCActivateCalls(hwnd)
	if len(calls) == 0 || calls[len(calls)-1] != 1 {
		t.Fatalf("WM_SHOWWINDOW did not reinforce WM_NCACTIVATE(1); calls = %v", calls)
	}

	// Minimizing must allow inactive WM_NCACTIVATE through without forcing active.
	const swShowMinNoActive = 7
	procTestShowWindow.Call(hwnd, swShowMinNoActive)
	if !isWindowIconic(hwnd) {
		t.Fatal("expected test window to be iconic after SW_SHOWMINNOACTIVE")
	}
	takeTestNCActivateCalls(hwnd)
	procVibrancySendMessageW.Call(hwnd, wmNCActivateVibrancy, 0, ncActivateNoPaint)
	calls = takeTestNCActivateCalls(hwnd)
	if len(calls) != 1 || calls[0] != 0 {
		t.Fatalf("minimized window WM_NCACTIVATE wParams = %v, want [0]", calls)
	}

	// Destroying the window must trigger WM_NCDESTROY cleanup and release state.
	procTestDestroyWindow.Call(hwnd)
	persistentVibrancyMu.Lock()
	_, stillTracked := persistentVibrancyStates[hwnd]
	persistentVibrancyMu.Unlock()
	if stillTracked {
		t.Fatal("persistentVibrancyStates still tracks destroyed HWND after WM_NCDESTROY")
	}
}
