//go:build windows

package app

import (
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32Clipboard      = syscall.NewLazyDLL("user32.dll")
	procOpenClipboard    = user32Clipboard.NewProc("OpenClipboard")
	procCloseClipboard   = user32Clipboard.NewProc("CloseClipboard")
	procEmptyClipboard   = user32Clipboard.NewProc("EmptyClipboard")
	procSetClipboardData = user32Clipboard.NewProc("SetClipboardData")

	kernel32Clipboard = syscall.NewLazyDLL("kernel32.dll")
	procGlobalAlloc   = kernel32Clipboard.NewProc("GlobalAlloc")
	procGlobalLock    = kernel32Clipboard.NewProc("GlobalLock")
	procGlobalUnlock  = kernel32Clipboard.NewProc("GlobalUnlock")
	procGlobalFree    = kernel32Clipboard.NewProc("GlobalFree")
	procRtlMoveMemory = kernel32Clipboard.NewProc("RtlMoveMemory")
)

func copyTextToClipboard(text string) error {
	if text == "" {
		return nil
	}
	u16 := utf16.Encode([]rune(text))
	u16 = append(u16, 0)
	bytesLen := uintptr(len(u16) * 2)

	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return fmt.Errorf("打开剪贴板失败：%v", err)
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, bytesLen)
	if hMem == 0 {
		return fmt.Errorf("分配剪贴板内存失败：%v", allocErr)
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("锁定剪贴板内存失败：%v", lockErr)
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), bytesLen)
	procGlobalUnlock.Call(hMem)

	setR, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem)
	if setR == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("写入剪贴板失败：%v", setErr)
	}
	return nil
}
