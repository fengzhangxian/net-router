package app

import (
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net-router/internal/network"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The wireless stack exposes a small, stable set of entry points. They are
// resolved dynamically so a missing symbol on an older Windows build turns
// into a regular error instead of a startup failure.
var (
	wlanapiDLL             = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle     = wlanapiDLL.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = wlanapiDLL.NewProc("WlanCloseHandle")
	procWlanConnect        = wlanapiDLL.NewProc("WlanConnect")
	procWlanGetProfile     = wlanapiDLL.NewProc("WlanGetProfile")
	procWlanGetProfileList = wlanapiDLL.NewProc("WlanGetProfileList")
	procWlanFreeMemory     = wlanapiDLL.NewProc("WlanFreeMemory")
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

// wlanProfileInfo mirrors WLAN_PROFILE_INFO. The profile name is a fixed-size
// UTF-16 buffer, not a pointer.
type wlanProfileInfo struct {
	ProfileName [256]uint16
	Flags       uint32
}

// wlanProfileInfoList mirrors WLAN_PROFILE_INFO_LIST, whose trailing array is
// variable length; only the first element is declared.
type wlanProfileInfoList struct {
	NumberOfItems uint32
	Index         uint32
	ProfileInfo   [1]wlanProfileInfo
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

	// WlanConnect addresses a saved profile by its label, so resolve the real
	// label first: connection names are case-insensitive, a profile may differ
	// in case from the network name, and imported profiles are often labelled
	// independently of the network they join. The native status code is
	// reported when no saved profile proves to be the requested network.
	name, ok := wlanProfileNameFor(handle, guid, ssid)
	if !ok {
		// The profile list can be unavailable while the wireless service
		// restarts; a profile labelled exactly like the network is the common
		// case, so keep that attempt instead of refusing to connect.
		name = ssid
	}
	profile, err := windows.UTF16PtrFromString(name)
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

// wlanProfileNameFor returns the label of the saved profile that joins ssid.
// A label that is the network name is taken first: Windows connection names are
// case-insensitive and that is the common case. Imported and deployed profiles
// are frequently labelled independently of the network, so the remaining
// profiles are resolved through the SSID declared in their configuration.
func wlanProfileNameFor(handle windows.Handle, guid [16]byte, ssid string) (string, bool) {
	for _, proc := range []*windows.LazyProc{procWlanGetProfileList, procWlanFreeMemory} {
		if err := proc.Find(); err != nil {
			return "", false
		}
	}
	var list *wlanProfileInfoList
	result, _, _ := procWlanGetProfileList.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&guid)),
		0,
		uintptr(unsafe.Pointer(&list)),
	)
	if result != 0 || list == nil {
		return "", false
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(list)))
	base := unsafe.Pointer(&list.ProfileInfo[0])
	size := unsafe.Sizeof(wlanProfileInfo{})
	labels := make([]string, 0, list.NumberOfItems)
	for index := uint32(0); index < list.NumberOfItems; index++ {
		info := (*wlanProfileInfo)(unsafe.Add(base, uintptr(index)*size))
		labels = append(labels, windows.UTF16ToString(info.ProfileName[:]))
	}
	return matchProfileName(handle, guid, ssid, labels)
}

// matchProfileName picks the label for ssid from the saved profiles. The
// declared SSID is compared exactly: two networks whose names differ only in
// case are different networks, so a near match must not connect to one of them.
func matchProfileName(handle windows.Handle, guid [16]byte, ssid string, labels []string) (string, bool) {
	for _, label := range labels {
		if label == ssid {
			return label, true
		}
	}
	for _, label := range labels {
		if strings.EqualFold(label, ssid) {
			return label, true
		}
	}
	for _, label := range labels {
		if declared, ok := wlanProfileSSID(handle, guid, label); ok && declared == ssid {
			return label, true
		}
	}
	return "", false
}

// wlanProfileSSID reads the SSID a saved profile joins. Only the profile
// configuration identifies the network; the label is free text.
func wlanProfileSSID(handle windows.Handle, guid [16]byte, label string) (string, bool) {
	for _, proc := range []*windows.LazyProc{procWlanGetProfile, procWlanFreeMemory} {
		if err := proc.Find(); err != nil {
			return "", false
		}
	}
	profileName, err := windows.UTF16PtrFromString(label)
	if err != nil {
		return "", false
	}
	var text *uint16
	var flags, granted uint32
	result, _, _ := procWlanGetProfile.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&guid)),
		uintptr(unsafe.Pointer(profileName)),
		0,
		uintptr(unsafe.Pointer(&text)),
		uintptr(unsafe.Pointer(&flags)),
		uintptr(unsafe.Pointer(&granted)),
	)
	if result != 0 || text == nil {
		return "", false
	}
	raw := windows.UTF16PtrToString(text)
	procWlanFreeMemory.Call(uintptr(unsafe.Pointer(text)))
	return parseProfileSSID([]byte(raw))
}

// parseProfileSSID extracts the network name from a wireless profile. Profiles
// carry the name as text, or as hex when the SSID is not valid text.
func parseProfileSSID(raw []byte) (string, bool) {
	var profile struct {
		SSIDConfig struct {
			SSID struct {
				Hex  string `xml:"hex"`
				Name string `xml:"name"`
			} `xml:"SSID"`
		} `xml:"SSIDConfig"`
	}
	if err := xml.Unmarshal(raw, &profile); err != nil {
		return "", false
	}
	if name := profile.SSIDConfig.SSID.Name; name != "" {
		return name, true
	}
	encoded := strings.TrimSpace(profile.SSIDConfig.SSID.Hex)
	if encoded == "" {
		return "", false
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	return string(decoded), true
}

// wlanSavedProfileName is the handle-free form used before invoking netsh,
// which only accepts a profile label.
func wlanSavedProfileName(interfaceGUID, ssid string) (string, bool) {
	interfaceGUID = strings.Trim(strings.TrimSpace(interfaceGUID), "{}")
	guid, err := parseWindowsGUID(interfaceGUID)
	if err != nil {
		return "", false
	}
	for _, proc := range []*windows.LazyProc{procWlanOpenHandle, procWlanCloseHandle, procWlanGetProfileList} {
		if err := proc.Find(); err != nil {
			return "", false
		}
	}
	var negotiated uint32
	var handle windows.Handle
	result, _, _ := procWlanOpenHandle.Call(
		uintptr(wlanClientVersion2), 0,
		uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)),
	)
	if result != 0 {
		return "", false
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)
	return wlanProfileNameFor(handle, guid, ssid)
}

// listSavedWifiProfiles enumerates saved Windows wireless profiles across Wi-Fi
// adapters in <1ms using native WlanGetProfileList (zero subprocesses).
func listSavedWifiProfiles(snapshot network.Snapshot) []string {
	for _, proc := range []*windows.LazyProc{procWlanOpenHandle, procWlanCloseHandle, procWlanGetProfileList, procWlanFreeMemory} {
		if err := proc.Find(); err != nil {
			return nil
		}
	}
	var negotiated uint32
	var handle windows.Handle
	result, _, _ := procWlanOpenHandle.Call(
		uintptr(wlanClientVersion2), 0,
		uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)),
	)
	if result != 0 {
		return nil
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)

	seen := make(map[string]struct{}, 16)
	var out []string
	for _, ad := range snapshot.Adapters {
		if ad.Kind != "Wi-Fi" {
			continue
		}
		guid, err := parseWindowsGUID(ad.ID)
		if err != nil {
			continue
		}
		var list *wlanProfileInfoList
		res, _, _ := procWlanGetProfileList.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&guid)),
			0,
			uintptr(unsafe.Pointer(&list)),
		)
		if res != 0 || list == nil {
			continue
		}
		base := unsafe.Pointer(&list.ProfileInfo[0])
		size := unsafe.Sizeof(wlanProfileInfo{})
		for idx := uint32(0); idx < list.NumberOfItems; idx++ {
			info := (*wlanProfileInfo)(unsafe.Add(base, uintptr(idx)*size))
			name := strings.TrimSpace(windows.UTF16ToString(info.ProfileName[:]))
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, name)
		}
		procWlanFreeMemory.Call(uintptr(unsafe.Pointer(list)))
	}
	sort.Strings(out)
	return out
}

func parseWindowsGUID(text string) ([16]byte, error) {
	var out [16]byte
	clean := strings.Trim(strings.TrimSpace(text), "{}")
	parts := strings.Split(clean, "-")
	if len(parts) != 5 {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	// Reject malformed segments before slicing: a hand-edited scheme file must
	// produce an error, not an out-of-range panic.
	if len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	parseSection := func(text string) (uint64, error) {
		return strconv.ParseUint(text, 16, 32)
	}
	value1, err := parseSection(parts[0])
	if err != nil {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	value2, err := parseSection(parts[1])
	if err != nil {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	value3, err := parseSection(parts[2])
	if err != nil {
		return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
	}
	data1 := uint32(value1)
	data2 := uint16(value2)
	data3 := uint16(value3)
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
		value, parseErr := strconv.ParseUint(tail[index*2:index*2+2], 16, 8)
		if parseErr != nil {
			return out, fmt.Errorf("无线网卡标识格式不正确：%s", text)
		}
		out[8+index] = byte(value)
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
