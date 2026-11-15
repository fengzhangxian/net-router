package app

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The wireless stack exposes a small, stable set of entry points. They are
// resolved dynamically so a missing symbol on an older Windows build turns
// into a regular error instead of a startup failure.
var (
	wlanapiDLL          = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle  = wlanapiDLL.NewProc("WlanOpenHandle")
	procWlanCloseHandle = wlanapiDLL.NewProc("WlanCloseHandle")
	procWlanConnect     = wlanapiDLL.NewProc("WlanConnect")
)

const (
	wlanClientVersion2        = 2
	wlanConnectionModeProfile = 0
	dot11BssTypeAny           = 3
)

type dot11SSID struct {
	Length uint32
	SSID   [32]byte
}

type wlanConnectionParameters struct {
	Mode             uint32
	Profile          *uint16
	SSID             *dot11SSID
	DesiredBssidList unsafe.Pointer
	BssType          uint32
	Flags            uint32
}

// wlanConnectProfile joins a saved wireless profile through the native
// wireless API. The profile is addressed by its interface GUID and SSID, so
// Windows never has to enumerate nearby networks. That path keeps working on
// machines whose location services are disabled by company policy.
func wlanConnectProfile(interfaceGUID string, ssid string) error {
	interfaceGUID = strings.Trim(strings.TrimSpace(interfaceGUID), "{}")
	ssid = strings.TrimSpace(ssid)
	if interfaceGUID == "" || ssid == "" {
		return errors.New("缺少无线网卡标识或网络名称")
	}
	guid, err := parseWindowsGUID(interfaceGUID)
	if err != nil {
		return err
	}

	for _, proc := range []*windows.LazyProc{procWlanOpenHandle, procWlanCloseHandle, procWlanConnect} {
		if err := proc.Find(); err != nil {
			return err
		}
	}
	var negotiated uint32
	var handle windows.Handle
	result, _, _ := procWlanOpenHandle.Call(
		uintptr(wlanClientVersion2), 0,
		uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)),
	)
	if result != 0 {
		return fmt.Errorf("无法打开无线接口：%w", windows.Errno(result))
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)
	profile, err := windows.UTF16PtrFromString(ssid)
	if err != nil {
		return err
	}
	params := wlanConnectionParameters{Mode: wlanConnectionModeProfile, Profile: profile, BssType: dot11BssTypeAny}
	result, _, _ = procWlanConnect.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&guid)),
		uintptr(unsafe.Pointer(&params)),
		0,
	)
	if result != 0 {
		return fmt.Errorf("无线连接请求被拒绝（错误码 %d）：%w", result, windows.Errno(result))
	}
	return nil
}

func parseWindowsGUID(text string) ([16]byte, error) {
	var out [16]byte
	clean := strings.Trim(text, "{}")
	parts := strings.Split(clean, "-")
	if len(parts) != 5 {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	var data1 uint32
	if _, err := fmt.Sscanf(parts[0], "%08X", &data1); err != nil {
		return out, err
	}
	var data2 uint16
	if _, err := fmt.Sscanf(parts[1], "%04X", &data2); err != nil {
		return out, err
	}
	var data3 uint16
	if _, err := fmt.Sscanf(parts[2], "%04X", &data3); err != nil {
		return out, err
	}
	out[0] = byte(data1)
	out[1] = byte(data1 >> 8)
	out[2] = byte(data1 >> 16)
	out[3] = byte(data1 >> 24)
	out[4] = byte(data2)
	out[5] = byte(data2 >> 8)
	out[6] = byte(data3)
	out[7] = byte(data3 >> 8)
	tail := parts[3] + parts[4]
	for index := 0; index < 8; index++ {
		var value uint8
		if _, err := fmt.Sscanf(tail[index*2:index*2+2], "%02X", &value); err != nil {
			return out, err
		}
		out[8+index] = value
	}
	return out, nil
}

func formatWindowsGUID(raw [16]byte) string {
	return fmt.Sprintf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		uint32(raw[3])<<24|uint32(raw[2])<<16|uint32(raw[1])<<8|uint32(raw[0]),
		uint16(raw[5])<<8|uint16(raw[4]),
		uint16(raw[7])<<8|uint16(raw[6]),
		raw[8], raw[9], raw[10], raw[11],
		raw[12], raw[13], raw[14], raw[15])
}
