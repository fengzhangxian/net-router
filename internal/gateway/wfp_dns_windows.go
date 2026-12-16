//go:build windows

package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
)

const (
	wfpRPCAuthNWinNT             = 10
	wfpSessionFlagDynamic        = 0x00000001
	wfpFilterFlagClearAction     = 0x00000008
	wfpActionPermit              = 0x00001002 // FWP_ACTION_PERMIT | FWP_ACTION_FLAG_TERMINATING
	wfpMatchEqual                = 0
	wfpDataTypeUint8             = 1
	wfpDataTypeUint16            = 2
	wfpDataTypeUint32            = 3
	wfpDataTypeUint64            = 4
	wfpIPProtoTCP                = 6
	wfpIPProtoUDP                = 17
	wfpInfiniteTimeoutMS         = 0xFFFFFFFF
	dnsHealthcheckProbeHost      = "healthcheck.netrouter.invalid."
	dnsHealthcheckProbeDomainKey = "healthcheck.netrouter.invalid"
)

var (
	wfpModFwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	wfpLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	wfpLayerALEAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7,
		Data2: 0xf4b5,
		Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	wfpCondIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49,
		Data2: 0x59c3,
		Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	wfpCondIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	wfpCondIPLocalAddress = windows.GUID{
		Data1: 0xd9ee00de,
		Data2: 0xc1ef,
		Data3: 0x4617,
		Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57},
	}
	wfpCondIPProtocol = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	wfpCondIPLocalPort = windows.GUID{
		Data1: 0x0c1ba1af,
		Data2: 0x5765,
		Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	wfpCondIPRemotePort = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}

	// Deterministic low/high-value GUIDs for Net Router's dynamic DNS permit sublayer.
	wfpGatewayProviderKey = windows.GUID{
		Data1: 0x00000001,
		Data2: 0x6e65,
		Data3: 0x7472,
		Data4: [8]byte{0x6f, 0x75, 0x74, 0x65, 0x72, 0x64, 0x6e, 0x01},
	}
	wfpGatewaySublayerKeyLow = windows.GUID{
		Data1: 0x00000001,
		Data2: 0x6e65,
		Data3: 0x7472,
		Data4: [8]byte{0x6f, 0x75, 0x74, 0x65, 0x72, 0x64, 0x6e, 0x02},
	}
	wfpGatewaySublayerKeyHigh = windows.GUID{
		Data1: 0xfffffffe,
		Data2: 0xffff,
		Data3: 0xffff,
		Data4: [8]byte{0xff, 0xff, 0x74, 0x65, 0x72, 0x64, 0x6e, 0x02},
	}

	wfpProcsMu sync.RWMutex
	wfpProcs   = map[string]*windows.LazyProc{}
)

// 64-bit Windows WFP ABI structs (verified against wireguard/windows/tunnel/firewall).
type wfpDisplayData0 struct {
	name        *uint16
	description *uint16
}

type wfpByteBlob struct {
	size uint32
	data *byte
}

type wfpValue0 struct {
	typ   uint32
	value uintptr
}

type wfpFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue wfpValue0
}

type wfpAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type wfpSession0 struct {
	sessionKey           windows.GUID
	displayData          wfpDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processID            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint8
}

type wfpProvider0 struct {
	providerKey  windows.GUID
	displayData  wfpDisplayData0
	flags        uint32
	providerData wfpByteBlob
	serviceName  *uint16
}

type wfpSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  wfpDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData wfpByteBlob
	weight       uint16
}

type wfpFilter0 struct {
	filterKey           windows.GUID
	displayData         wfpDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        wfpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              wfpValue0
	numFilterConditions uint32
	filterCondition     *wfpFilterCondition0
	action              wfpAction0
	_                   [4]byte
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     wfpValue0
}

func wfpProc(name string) *windows.LazyProc {
	wfpProcsMu.RLock()
	p := wfpProcs[name]
	wfpProcsMu.RUnlock()
	if p != nil {
		return p
	}
	wfpProcsMu.Lock()
	defer wfpProcsMu.Unlock()
	if p = wfpProcs[name]; p == nil {
		p = wfpModFwpuclnt.NewProc(name)
		wfpProcs[name] = p
	}
	return p
}

//go:uintptrescapes
func wfpCall(name string, args ...uintptr) error {
	proc := wfpProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	code, _, _ := proc.Call(args...)
	if code != 0 {
		return fmt.Errorf("%s: %w", name, windows.Errno(code))
	}
	return nil
}

// dnsWFPGuard owns a dynamic Windows Filtering Platform (WFP) session that
// hard-permits DNS traffic (port 53 UDP/TCP) specifically toward Net Router's
// local DNS listener and Net Router's own WinTUN interface. Because the session
// uses FWPM_SESSION_FLAG_DYNAMIC, Windows BFE automatically removes all objects
// on Close() or even if the process exits unexpectedly.
type dnsWFPGuard struct {
	mu      sync.Mutex
	session uintptr
}

func openDNSPermitWFP(dnsIP string, tunLUID uint64) (*dnsWFPGuard, error) {
	return openDNSPermitWFPWithPriority(dnsIP, tunLUID, false)
}

func openDNSPermitWFPWithPriority(dnsIP string, tunLUID uint64, highGUID bool) (*dnsWFPGuard, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return nil, errors.New("WFP DNS permit requires 64-bit Windows")
	}
	parsedIP, err := netip.ParseAddr(strings.TrimSpace(dnsIP))
	if err != nil || !parsedIP.Unmap().Is4() {
		return nil, fmt.Errorf("invalid DNS IP %q for WFP permit", dnsIP)
	}
	ip4 := parsedIP.Unmap().As4()
	ipHostOrder := binary.BigEndian.Uint32(ip4[:])

	sessName, _ := windows.UTF16PtrFromString("Net Router Gateway DNS")
	sessDesc, _ := windows.UTF16PtrFromString("Dynamic session permitting Net Router local DNS")
	sess := wfpSession0{
		displayData:          wfpDisplayData0{name: sessName, description: sessDesc},
		flags:                wfpSessionFlagDynamic,
		txnWaitTimeoutInMSec: wfpInfiniteTimeoutMS,
	}
	var handle uintptr
	if err := wfpCall("FwpmEngineOpen0", 0, wfpRPCAuthNWinNT, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&handle))); err != nil {
		runtime.KeepAlive(sess)
		runtime.KeepAlive(sessName)
		runtime.KeepAlive(sessDesc)
		return nil, err
	}
	runtime.KeepAlive(sess)
	runtime.KeepAlive(sessName)
	runtime.KeepAlive(sessDesc)

	if err := wfpCall("FwpmTransactionBegin0", handle, 0); err != nil {
		_ = wfpCall("FwpmEngineClose0", handle)
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = wfpCall("FwpmTransactionAbort0", handle)
			_ = wfpCall("FwpmEngineClose0", handle)
		}
	}()

	provKey, err := windows.GenerateGUID()
	if err != nil {
		provKey = wfpGatewayProviderKey
	}
	subKey := wfpGatewaySublayerKeyLow
	if highGUID {
		subKey = wfpGatewaySublayerKeyHigh
	}

	provName, _ := windows.UTF16PtrFromString("Net Router Gateway")
	provDesc, _ := windows.UTF16PtrFromString("Net Router transparent gateway provider")
	provider := wfpProvider0{
		providerKey: provKey,
		displayData: wfpDisplayData0{name: provName, description: provDesc},
	}
	if err := wfpCall("FwpmProviderAdd0", handle, uintptr(unsafe.Pointer(&provider)), 0); err != nil {
		runtime.KeepAlive(provider)
		runtime.KeepAlive(provName)
		runtime.KeepAlive(provDesc)
		return nil, err
	}
	runtime.KeepAlive(provider)
	runtime.KeepAlive(provName)
	runtime.KeepAlive(provDesc)

	subName, _ := windows.UTF16PtrFromString("Net Router Gateway DNS Permit")
	subDesc, _ := windows.UTF16PtrFromString("Permits DNS to Net Router loopback resolver and WinTUN")
	sublayer := wfpSublayer0{
		subLayerKey: subKey,
		displayData: wfpDisplayData0{name: subName, description: subDesc},
		providerKey: &provKey,
		weight:      ^uint16(0), // 0xFFFF highest sublayer priority
	}
	if err := wfpCall("FwpmSubLayerAdd0", handle, uintptr(unsafe.Pointer(&sublayer)), 0); err != nil {
		// Fall back to a fresh random GUID if a previous dynamic sublayer is still tearing down.
		if genErr := func() error {
			altKey, gErr := windows.GenerateGUID()
			if gErr != nil {
				return err
			}
			subKey = altKey
			sublayer.subLayerKey = subKey
			return wfpCall("FwpmSubLayerAdd0", handle, uintptr(unsafe.Pointer(&sublayer)), 0)
		}(); genErr != nil {
			runtime.KeepAlive(sublayer)
			runtime.KeepAlive(subName)
			runtime.KeepAlive(subDesc)
			return nil, genErr
		}
	}
	runtime.KeepAlive(sublayer)
	runtime.KeepAlive(subName)
	runtime.KeepAlive(subDesc)

	addPermitFilter := func(name string, layer windows.GUID, conds []wfpFilterCondition0) error {
		nPtr, _ := windows.UTF16PtrFromString(name)
		dPtr, _ := windows.UTF16PtrFromString("Hard-permit Net Router local DNS")
		var filterID uint64
		f := wfpFilter0{
			displayData:         wfpDisplayData0{name: nPtr, description: dPtr},
			flags:               wfpFilterFlagClearAction,
			providerKey:         &provKey,
			layerKey:            layer,
			subLayerKey:         subKey,
			weight:              wfpValue0{typ: wfpDataTypeUint8, value: uintptr(15)},
			numFilterConditions: uint32(len(conds)),
			filterCondition:     &conds[0],
			action:              wfpAction0{typ: wfpActionPermit},
		}
		fErr := wfpCall("FwpmFilterAdd0", handle, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&filterID)))
		runtime.KeepAlive(f)
		runtime.KeepAlive(conds)
		runtime.KeepAlive(nPtr)
		runtime.KeepAlive(dPtr)
		return fErr
	}

	// 1. Outbound DNS (UDP/TCP) to Net Router's loopback DNS listener (e.g. 127.0.0.53:53).
	remoteDNSConds := []wfpFilterCondition0{
		{
			fieldKey:       wfpCondIPRemoteAddress,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint32, value: uintptr(ipHostOrder)},
		},
		{
			fieldKey:       wfpCondIPRemotePort,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint16, value: uintptr(53)},
		},
		{
			fieldKey:       wfpCondIPProtocol,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoUDP)},
		},
		{
			fieldKey:       wfpCondIPProtocol,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoTCP)},
		},
	}
	if err := addPermitFilter("Net Router permit outbound loopback DNS", wfpLayerALEAuthConnectV4, remoteDNSConds); err != nil {
		return nil, err
	}
	if err := addPermitFilter("Net Router permit inbound loopback DNS reply", wfpLayerALEAuthRecvAcceptV4, remoteDNSConds); err != nil {
		return nil, err
	}

	// 2. Inbound DNS (UDP/TCP) accepted by Net Router's loopback DNS server socket.
	localDNSConds := []wfpFilterCondition0{
		{
			fieldKey:       wfpCondIPLocalAddress,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint32, value: uintptr(ipHostOrder)},
		},
		{
			fieldKey:       wfpCondIPLocalPort,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint16, value: uintptr(53)},
		},
		{
			fieldKey:       wfpCondIPProtocol,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoUDP)},
		},
		{
			fieldKey:       wfpCondIPProtocol,
			matchType:      wfpMatchEqual,
			conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoTCP)},
		},
	}
	if err := addPermitFilter("Net Router permit local DNS server accept", wfpLayerALEAuthRecvAcceptV4, localDNSConds); err != nil {
		return nil, err
	}

	// 3. Outbound/Inbound port-53 traffic routed onto Net Router's own WinTUN adapter.
	if tunLUID != 0 {
		luidVal := tunLUID
		var pinner runtime.Pinner
		pinner.Pin(&luidVal)
		defer pinner.Unpin()
		tunDNSConds := []wfpFilterCondition0{
			{
				fieldKey:       wfpCondIPLocalInterface,
				matchType:      wfpMatchEqual,
				conditionValue: wfpValue0{typ: wfpDataTypeUint64, value: uintptr(unsafe.Pointer(&luidVal))},
			},
			{
				fieldKey:       wfpCondIPRemotePort,
				matchType:      wfpMatchEqual,
				conditionValue: wfpValue0{typ: wfpDataTypeUint16, value: uintptr(53)},
			},
			{
				fieldKey:       wfpCondIPProtocol,
				matchType:      wfpMatchEqual,
				conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoUDP)},
			},
			{
				fieldKey:       wfpCondIPProtocol,
				matchType:      wfpMatchEqual,
				conditionValue: wfpValue0{typ: wfpDataTypeUint8, value: uintptr(wfpIPProtoTCP)},
			},
		}
		if err := addPermitFilter("Net Router permit outbound WinTUN DNS", wfpLayerALEAuthConnectV4, tunDNSConds); err != nil {
			runtime.KeepAlive(luidVal)
			return nil, err
		}
		if err := addPermitFilter("Net Router permit inbound WinTUN DNS", wfpLayerALEAuthRecvAcceptV4, tunDNSConds); err != nil {
			runtime.KeepAlive(luidVal)
			return nil, err
		}
		runtime.KeepAlive(luidVal)
	}

	if err := wfpCall("FwpmTransactionCommit0", handle); err != nil {
		return nil, err
	}
	committed = true
	return &dnsWFPGuard{session: handle}, nil
}

func (g *dnsWFPGuard) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	h := g.session
	g.session = 0
	g.mu.Unlock()
	if h != 0 {
		_ = wfpCall("FwpmEngineClose0", h)
	}
}

// probeLoopbackDNSReachable verifies that normal OS sockets can actually reach
// Net Router's loopback DNS listener over both UDP and TCP port 53 (catching
// third-party WFP port-53 blockers before installing NRPT).
func probeLoopbackDNSReachable(listenIP string) error {
	addr := net.JoinHostPort(strings.TrimSpace(listenIP), "53")
	tcpConn, err := net.DialTimeout("tcp4", addr, 600*time.Millisecond)
	if err != nil {
		return fmt.Errorf("TCP %s 不可达: %w", addr, err)
	}
	_ = tcpConn.Close()

	udpConn, err := net.DialTimeout("udp4", addr, 600*time.Millisecond)
	if err != nil {
		return fmt.Errorf("UDP %s 不可达: %w", addr, err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(600 * time.Millisecond))

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x4E52, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(dnsHealthcheckProbeHost),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return err
	}
	if _, err = udpConn.Write(wire); err != nil {
		return fmt.Errorf("UDP %s 发送失败: %w", addr, err)
	}
	buf := make([]byte, 512)
	n, err := udpConn.Read(buf)
	if err != nil || n < 12 {
		return fmt.Errorf("UDP %s 未收到响应: %w", addr, err)
	}
	return nil
}
