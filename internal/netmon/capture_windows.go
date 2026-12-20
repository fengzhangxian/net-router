//go:build windows

package netmon

import (
	"context"
	"encoding/binary"
	"fmt"
	"net-router/internal/logging"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	// Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
	guidKernelNetwork = syscall.GUID{
		Data1: 0x7dd42a49, Data2: 0x5329, Data3: 0x4832,
		Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88},
	}
	// Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
	guidDNSClient = syscall.GUID{
		Data1: 0x1c95126e, Data2: 0x7eea, Data3: 0x49a9,
		Data4: [8]byte{0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d},
	}
	// Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
	guidKernelProcess = syscall.GUID{
		Data1: 0x22fb2cd6, Data2: 0x0e7b, Data3: 0x422b,
		Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
	}
	// Microsoft-Windows-NDIS-PacketCapture {2ED6006E-4729-4609-B423-3EE7BCD678EF}
	guidNDISCapture = syscall.GUID{
		Data1: 0x2ed6006e, Data2: 0x4729, Data3: 0x4609,
		Data4: [8]byte{0xb4, 0x23, 0x3e, 0xe7, 0xbc, 0xd6, 0x78, 0xef},
	}
)

const (
	etwSessionName           = "NetRouterNetMon"
	wnodeFlagTracedGUID      = 0x00020000
	eventTraceRealTimeMode   = 0x00000100
	eventTraceControlStop    = 1
	eventControlCodeDisable  = 0
	eventControlCodeEnable   = 1
	processTraceModeRealTime = 0x00000100
	processTraceModeEventRec = 0x10000000
	traceLevelInfo           = 4
	invalidProcessedTrace    = ^uintptr(0)
	processQueryLimitedInfo  = 0x1000
	th32csSnapProcess        = 0x00000002
	kernelNetKeywordIPv4IPv6 = 0x30
	kernelProcKeywordProcess = 0x10
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              syscall.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type tracePropertiesWithName struct {
	Props eventTraceProperties
	Name  [128]uint16
}

type eventTraceHeader struct {
	Size        uint16
	HeaderType  uint8
	MarkerFlags uint8
	Type        uint8
	Level       uint8
	Version     uint16
	ThreadId    uint32
	ProcessId   uint32
	TimeStamp   int64
	Guid        syscall.GUID
	KernelTime  uint32
	UserTime    uint32
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceId       uint32
	ParentInstanceId uint32
	ParentGuid       syscall.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type systemTime struct {
	Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds uint16
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate systemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate systemTime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	VersionDetail      uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    syscall.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	_                  uint32
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	_                   uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	_                   uint32
	Context             uintptr
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      syscall.GUID
	EventDescriptor eventDescriptor
	KernelTime      uint32
	UserTime        uint32
	ActivityId      syscall.GUID
}

type etwBufferContext struct {
	ProcessorNumber uint8
	Alignment       uint8
	LoggerId        uint16
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     etwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          *byte
	UserContext       uintptr
}

type propertyDataDescriptor struct {
	PropertyName uint64
	ArrayIndex   uint32
	Reserved     uint32
}

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procCloseTrace     = advapi32.NewProc("CloseTrace")

	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess             = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImgName = kernel32.NewProc("QueryFullProcessImageNameW")
	procQueryDosDeviceW         = kernel32.NewProc("QueryDosDeviceW")
	procGetLogicalDrives        = kernel32.NewProc("GetLogicalDrives")
	procCloseHandle             = kernel32.NewProc("CloseHandle")

	tdhDLL             = syscall.NewLazyDLL("tdh.dll")
	procTdhGetProperty = tdhDLL.NewProc("TdhGetProperty")

	propNameImageName, _ = syscall.UTF16PtrFromString("ImageName")
)

var (
	activeBackendPtr atomic.Pointer[windowsETWBackend]
	etwCallbackOnce  sync.Once
	etwCallbackPtr   uintptr
	etwLastPanicSec  atomic.Int64
)

func getETWCallback() uintptr {
	etwCallbackOnce.Do(func() {
		etwCallbackPtr = syscall.NewCallback(onETWEventRecord)
	})
	return etwCallbackPtr
}

type deviceMapping struct {
	ntPrefix      string // e.g. "\Device\HarddiskVolume3"
	ntPrefixLower string // pre-lowercased for zero-alloc matching
	dosPrefix     string // e.g. "C:"
}

type recentTCPSendSlot struct {
	pid     uint32
	srcPort uint16
	dstPort uint16
	dstIP   netip.Addr
	unixSec int64
}

type trafficBatchSlot struct {
	sample TrafficSample
	used   bool
}

const trafficBatchFlushInterval = int64(250 * time.Millisecond)

type windowsETWBackend struct {
	lifecycleMu   sync.Mutex
	mu            sync.Mutex
	mon           *Monitor
	sessionHandle uintptr
	traceHandle   uintptr
	wg            sync.WaitGroup
	running       bool
	deviceMap     []deviceMapping
	recentTCPSend [256]recentTCPSendSlot
	recentUDPSend [256]recentTCPSendSlot

	trafficMu        sync.Mutex
	trafficSlots     [128]trafficBatchSlot
	lastTrafficFlush int64
	pendingTraffic   atomic.Bool
}

// skipHotTCPSend returns true on the single-threaded ETW consumer goroutine
// when an already-observed TCP flow emits repeat Send events within 2s,
// avoiding per-packet mutex/process-table contention under high throughput.
func (b *windowsETWBackend) skipHotTCPSend(pid uint32, srcPort, dstPort uint16, dstIP netip.Addr, nowUnix int64) bool {
	return skipHotSendSlot(&b.recentTCPSend, pid, srcPort, dstPort, dstIP, nowUnix, 2)
}

func (b *windowsETWBackend) skipHotUDPSend(pid uint32, srcPort, dstPort uint16, dstIP netip.Addr, nowUnix int64) bool {
	return skipHotSendSlot(&b.recentUDPSend, pid, srcPort, dstPort, dstIP, nowUnix, 1)
}

func skipHotSendSlot(table *[256]recentTCPSendSlot, pid uint32, srcPort, dstPort uint16, dstIP netip.Addr, nowUnix, windowSec int64) bool {
	h := pid ^ (uint32(srcPort) << 16) ^ uint32(dstPort)
	if dstIP.Is4() {
		a4 := dstIP.As4()
		h ^= uint32(a4[2])<<8 | uint32(a4[3])
	}
	idx := (h ^ (h >> 8) ^ (h >> 16)) & 255
	slot := &table[idx]
	if delta := nowUnix - slot.unixSec; slot.pid == pid && slot.srcPort == srcPort && slot.dstPort == dstPort && slot.dstIP == dstIP && delta >= 0 && delta < windowSec {
		return true
	}
	*slot = recentTCPSendSlot{pid: pid, srcPort: srcPort, dstPort: dstPort, dstIP: dstIP, unixSec: nowUnix}
	return false
}

func (b *windowsETWBackend) HasPendingTraffic() bool {
	return b != nil && b.pendingTraffic.Load()
}

func (b *windowsETWBackend) FlushTraffic(m *Monitor, now time.Time) {
	if b == nil || m == nil || !b.pendingTraffic.Load() {
		return
	}
	var drained [128]TrafficSample
	n := 0
	b.trafficMu.Lock()
	for i := range b.trafficSlots {
		if b.trafficSlots[i].used {
			drained[n] = b.trafficSlots[i].sample
			n++
			b.trafficSlots[i] = trafficBatchSlot{}
		}
	}
	b.lastTrafficFlush = now.UnixNano()
	b.pendingTraffic.Store(false)
	b.trafficMu.Unlock()
	if n > 0 {
		m.ObserveTrafficBatch(drained[:n], now)
	}
}

func (b *windowsETWBackend) recordTraffic(m *Monitor, proto uint8, addrA netip.Addr, portA uint16, addrB netip.Addr, portB uint16, tx, rx uint64, now time.Time) {
	if b == nil || m == nil || (tx == 0 && rx == 0) {
		return
	}
	addrA = addrA.Unmap()
	addrB = addrB.Unmap()
	if !addrA.IsValid() || !addrB.IsValid() || addrA.IsLoopback() || addrB.IsLoopback() {
		return
	}
	// Symmetric hash so both Send (local->remote) and Recv (remote->local)
	// land on the exact same slot and coalesce without eviction.
	h := uint32(proto) ^ uint32(portA) ^ uint32(portB)
	if addrA.Is4() && addrB.Is4() {
		a4 := addrA.As4()
		b4 := addrB.As4()
		h ^= uint32(a4[2]^b4[2])<<8 | uint32(a4[3]^b4[3])
	} else if addrA.Is6() && addrB.Is6() {
		a16 := addrA.As16()
		b16 := addrB.As16()
		h ^= uint32(a16[14]^b16[14])<<8 | uint32(a16[15]^b16[15])
	}
	idx := (h ^ (h >> 7) ^ (h >> 14)) & 127

	nowNano := now.UnixNano()
	// Capacity must hold 1 evicted slot on collision plus all 128 drained slots
	// when a hash collision coincides with a 250ms full-table flush.
	var flushBuf [len(b.trafficSlots) + 1]TrafficSample
	flushN := 0

	b.trafficMu.Lock()
	slot := &b.trafficSlots[idx]
	sameForward := slot.used && slot.sample.Proto == proto &&
		slot.sample.AddrA == addrA && slot.sample.PortA == portA &&
		slot.sample.AddrB == addrB && slot.sample.PortB == portB
	sameReverse := !sameForward && slot.used && slot.sample.Proto == proto &&
		slot.sample.AddrA == addrB && slot.sample.PortA == portB &&
		slot.sample.AddrB == addrA && slot.sample.PortB == portA
	if sameForward || sameReverse {
		slot.sample.TX += tx
		slot.sample.RX += rx
	} else {
		if slot.used && flushN < len(flushBuf) {
			flushBuf[flushN] = slot.sample
			flushN++
		}
		*slot = trafficBatchSlot{
			sample: TrafficSample{
				Proto: proto,
				AddrA: addrA,
				PortA: portA,
				AddrB: addrB,
				PortB: portB,
				TX:    tx,
				RX:    rx,
			},
			used: true,
		}
	}
	if !b.pendingTraffic.Load() {
		b.pendingTraffic.Store(true)
	}
	if b.lastTrafficFlush == 0 {
		b.lastTrafficFlush = nowNano
	} else if nowNano-b.lastTrafficFlush >= trafficBatchFlushInterval || nowNano < b.lastTrafficFlush {
		for i := range b.trafficSlots {
			if b.trafficSlots[i].used && flushN < len(flushBuf) {
				flushBuf[flushN] = b.trafficSlots[i].sample
				flushN++
				b.trafficSlots[i] = trafficBatchSlot{}
			}
		}
		b.lastTrafficFlush = nowNano
		b.pendingTraffic.Store(false)
	}
	b.trafficMu.Unlock()

	if flushN > 0 {
		m.ObserveTrafficBatch(flushBuf[:flushN], now)
	}
}

func newPlatformBackend() captureBackend {
	return &windowsETWBackend{}
}

func (b *windowsETWBackend) Supported() bool { return true }

// StopOrphanSession cleans up any leftover NetRouterNetMon ETW session (e.g. during --cleanup).
func StopOrphanSession() {
	stopETWSession(etwSessionName)
}

func (b *windowsETWBackend) Start(m *Monitor, enableSNI bool) error {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running {
		return nil
	}
	b.mon = m
	b.deviceMap = buildDosDeviceMap()
	b.recentTCPSend = [256]recentTCPSendSlot{}
	b.recentUDPSend = [256]recentTCPSendSlot{}
	b.trafficMu.Lock()
	b.trafficSlots = [128]trafficBatchSlot{}
	b.lastTrafficFlush = 0
	b.pendingTraffic.Store(false)
	b.trafficMu.Unlock()

	sessionHandle, err := startETWSession(etwSessionName)
	if err != nil {
		return err
	}

	if err := enableETWProvider(sessionHandle, &guidKernelNetwork, eventControlCodeEnable, traceLevelInfo, kernelNetKeywordIPv4IPv6); err != nil {
		stopETWSession(etwSessionName)
		return fmt.Errorf("启用系统网络事件失败：%w", err)
	}
	if err := enableETWProvider(sessionHandle, &guidDNSClient, eventControlCodeEnable, traceLevelInfo, ^uint64(0)); err != nil {
		stopETWSession(etwSessionName)
		return fmt.Errorf("启用系统 DNS 事件失败：%w", err)
	}
	// Kernel-Process is best-effort: even if unavailable, OpenProcess still resolves running processes.
	_ = enableETWProvider(sessionHandle, &guidKernelProcess, eventControlCodeEnable, traceLevelInfo, kernelProcKeywordProcess)

	if enableSNI {
		if err := enableETWProvider(sessionHandle, &guidNDISCapture, eventControlCodeEnable, traceLevelInfo, ^uint64(0)); err != nil {
			_ = err
		}
	}

	nameUTF16, _ := syscall.UTF16PtrFromString(etwSessionName)
	var logfile eventTraceLogfileW
	logfile.LoggerName = nameUTF16
	logfile.ProcessTraceMode = processTraceModeRealTime | processTraceModeEventRec
	logfile.EventRecordCallback = getETWCallback()

	traceHandle, _, openErr := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	if traceHandle == invalidProcessedTrace {
		stopETWSession(etwSessionName)
		return fmt.Errorf("打开 ETW 实时流失败：%v", openErr)
	}

	activeBackendPtr.Store(b)

	b.sessionHandle = sessionHandle
	b.traceHandle = traceHandle
	b.running = true

	b.wg.Add(1)
	go func(h uintptr) {
		defer b.wg.Done()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		handles := [1]uintptr{h}
		procProcessTrace.Call(uintptr(unsafe.Pointer(&handles[0])), 1, 0, 0)
	}(traceHandle)

	return nil
}

func (b *windowsETWBackend) Stop() {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	b.mu.Lock()
	if !b.running {
		b.mu.Unlock()
		return
	}
	traceHandle := b.traceHandle
	b.running = false
	b.sessionHandle = 0
	b.traceHandle = 0
	b.mu.Unlock()

	stopETWSession(etwSessionName)
	if traceHandle != 0 && traceHandle != invalidProcessedTrace {
		procCloseTrace.Call(traceHandle)
	}
	b.wg.Wait()
	if b.mon != nil {
		b.FlushTraffic(b.mon, time.Now())
	}

	activeBackendPtr.CompareAndSwap(b, nil)
}

func (b *windowsETWBackend) SetSNIEnabled(enabled bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.running || b.sessionHandle == 0 {
		return nil
	}
	if enabled {
		return enableETWProvider(b.sessionHandle, &guidNDISCapture, eventControlCodeEnable, traceLevelInfo, ^uint64(0))
	}
	return enableETWProvider(b.sessionHandle, &guidNDISCapture, eventControlCodeDisable, traceLevelInfo, ^uint64(0))
}

func (b *windowsETWBackend) QueryProcess(pid uint32) (string, string) {
	if pid == 0 || pid == 4 {
		return "System", ""
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return "", ""
	}
	defer procCloseHandle.Call(h)
	var buf [512]uint16
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImgName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 || size == 0 {
		return "", ""
	}
	full := syscall.UTF16ToString(buf[:size])
	return filepath.Base(full), full
}

// PreloadSystemState snapshots running processes (fast Toolhelp32 name-only
// pass, zero OpenProcess calls) and loads the system hosts file synchronously.
// Windows DNS cache preload runs via PreloadDNSCacheAsync under Monitor's
// cancellable lifecycle context after ETW startup succeeds.
func (b *windowsETWBackend) PreloadSystemState(m *Monitor) int {
	if m == nil {
		return 0
	}
	now := time.Now()
	b.preloadProcesses(m, now)
	preloadHostsFile(m)
	return 0
}

func (b *windowsETWBackend) PreloadDNSCacheAsync(ctx context.Context, m *Monitor) int {
	if m == nil || ctx.Err() != nil {
		return 0
	}
	return preloadWindowsDNSCache(ctx, m, time.Now())
}

func (b *windowsETWBackend) preloadProcesses(m *Monitor, now time.Time) {
	snap, err := syscall.CreateToolhelp32Snapshot(th32csSnapProcess, 0)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return
	}
	batch := make([]procSeed, 0, 256)
	for {
		pid := entry.ProcessID
		if pid > 0 {
			if exe := syscall.UTF16ToString(entry.ExeFile[:]); exe != "" {
				batch = append(batch, procSeed{PID: pid, Name: exe})
			}
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	m.observeProcessesBatch(batch, now)
}

func preloadHostsFile(m *Monitor) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	raw, err := os.ReadFile(filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts"))
	if err != nil {
		return
	}
	m.ObserveHosts(parseHostsContent(string(raw)))
}

func preloadWindowsDNSCache(parent context.Context, m *Monitor, now time.Time) int {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ipconfig.exe", "/displaydns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil || len(out) == 0 || ctx.Err() != nil {
		return 0
	}
	entries := parseDisplayDNSOutput(string(out))
	loaded := 0
	for domain, ips := range entries {
		if ctx.Err() != nil {
			break
		}
		if len(ips) > 0 {
			m.ObserveDNS(0, domain, ips, SourceDNSCache, now)
			loaded++
		}
	}
	return loaded
}

func onETWEventRecord(rec *eventRecord) uintptr {
	if rec == nil || rec.UserDataLength == 0 || rec.UserData == nil {
		return 0
	}
	b := activeBackendPtr.Load()
	if b == nil || b.mon == nil {
		return 0
	}

	mon := b.mon
	defer func() {
		if r := recover(); r != nil {
			nowSec := time.Now().Unix()
			prev := etwLastPanicSec.Load()
			if nowSec-prev >= 60 && etwLastPanicSec.CompareAndSwap(prev, nowSec) {
				root := mon.cfg.DataDir
				if root != "" {
					root = filepath.Dir(root)
					logging.AppendRuntimeLog(root, fmt.Sprintf("网络监控 ETW 回调发生异常（已拦截保护）：%v\n%s", r, string(debug.Stack())))
				}
			}
		}
	}()
	prov := rec.EventHeader.ProviderId
	id := rec.EventHeader.EventDescriptor.Id

	switch prov {
	case guidKernelNetwork:
		mon.evKernelNet.Add(1)
		switch id {
		case 10, 11, 12, 26, 27, 28, 42, 43, 58, 59:
			data := unsafe.Slice(rec.UserData, int(rec.UserDataLength))
			handleKernelNetworkEvent(b, mon, id, data, time.Now())
		}
	case guidNDISCapture:
		mon.evPacket.Add(1)
		if id == 1001 {
			data := unsafe.Slice(rec.UserData, int(rec.UserDataLength))
			handleNDISPacketEvent(mon, data)
		}
	case guidDNSClient:
		mon.evDNSClient.Add(1)
		if id == 3008 || id == 3018 || id == 3020 {
			data := unsafe.Slice(rec.UserData, int(rec.UserDataLength))
			handleDNSClientEvent(mon, id, rec.EventHeader.EventDescriptor.Version, rec.EventHeader.ProcessId, data, time.Now())
		}
	case guidKernelProcess:
		if id == 1 { // ProcessStart
			data := unsafe.Slice(rec.UserData, int(rec.UserDataLength))
			handleKernelProcessStart(b, mon, rec, data, time.Now())
		}
	}
	return 0
}

func handleKernelNetworkEvent(eb *windowsETWBackend, m *Monitor, id uint16, b []byte, now time.Time) {
	switch id {
	case 10, 12: // TCPv4 Send / Connect
		if len(b) < 20 {
			return
		}
		pid := binary.LittleEndian.Uint32(b[0:4])
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		dstIP := netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]})
		srcIP := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		dstPort := binary.BigEndian.Uint16(b[16:18])
		srcPort := binary.BigEndian.Uint16(b[18:20])
		if id != 10 || eb == nil || !eb.skipHotTCPSend(pid, srcPort, dstPort, dstIP, now.Unix()) {
			m.ObserveConnection(pid, "TCP", srcIP, srcPort, dstIP, dstPort, now)
		}
		if id == 10 && size > 0 && eb != nil {
			eb.recordTraffic(m, protoTCP, srcIP, srcPort, dstIP, dstPort, size, 0, now)
		}
	case 11: // TCPv4 Recv
		if len(b) < 20 || eb == nil {
			return
		}
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		if size == 0 {
			return
		}
		daddr := netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]})
		saddr := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		dport := binary.BigEndian.Uint16(b[16:18])
		sport := binary.BigEndian.Uint16(b[18:20])
		eb.recordTraffic(m, protoTCP, daddr, dport, saddr, sport, 0, size, now)
	case 26, 28: // TCPv6 Send / Connect
		if len(b) < 44 {
			return
		}
		pid := binary.LittleEndian.Uint32(b[0:4])
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		dstIP := netip.AddrFrom16([16]byte(b[8:24]))
		srcIP := netip.AddrFrom16([16]byte(b[24:40]))
		dstPort := binary.BigEndian.Uint16(b[40:42])
		srcPort := binary.BigEndian.Uint16(b[42:44])
		if id != 26 || eb == nil || !eb.skipHotTCPSend(pid, srcPort, dstPort, dstIP, now.Unix()) {
			m.ObserveConnection(pid, "TCP", srcIP, srcPort, dstIP, dstPort, now)
		}
		if id == 26 && size > 0 && eb != nil {
			eb.recordTraffic(m, protoTCP, srcIP, srcPort, dstIP, dstPort, size, 0, now)
		}
	case 27: // TCPv6 Recv
		if len(b) < 44 || eb == nil {
			return
		}
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		if size == 0 {
			return
		}
		daddr := netip.AddrFrom16([16]byte(b[8:24]))
		saddr := netip.AddrFrom16([16]byte(b[24:40]))
		dport := binary.BigEndian.Uint16(b[40:42])
		sport := binary.BigEndian.Uint16(b[42:44])
		eb.recordTraffic(m, protoTCP, daddr, dport, saddr, sport, 0, size, now)
	case 42: // UDPv4 Send
		if len(b) < 20 {
			return
		}
		pid := binary.LittleEndian.Uint32(b[0:4])
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		dstIP := netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]})
		srcIP := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		dstPort := binary.BigEndian.Uint16(b[16:18])
		srcPort := binary.BigEndian.Uint16(b[18:20])
		if eb == nil || !eb.skipHotUDPSend(pid, srcPort, dstPort, dstIP, now.Unix()) {
			m.ObserveConnection(pid, "UDP", srcIP, srcPort, dstIP, dstPort, now)
		}
		if size > 0 && eb != nil {
			eb.recordTraffic(m, protoUDP, srcIP, srcPort, dstIP, dstPort, size, 0, now)
		}
	case 43: // UDPv4 Recv
		if len(b) < 20 || eb == nil {
			return
		}
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		if size == 0 {
			return
		}
		daddr := netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]})
		saddr := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		dport := binary.BigEndian.Uint16(b[16:18])
		sport := binary.BigEndian.Uint16(b[18:20])
		eb.recordTraffic(m, protoUDP, daddr, dport, saddr, sport, 0, size, now)
	case 58: // UDPv6 Send
		if len(b) < 44 {
			return
		}
		pid := binary.LittleEndian.Uint32(b[0:4])
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		dstIP := netip.AddrFrom16([16]byte(b[8:24]))
		srcIP := netip.AddrFrom16([16]byte(b[24:40]))
		dstPort := binary.BigEndian.Uint16(b[40:42])
		srcPort := binary.BigEndian.Uint16(b[42:44])
		if eb == nil || !eb.skipHotUDPSend(pid, srcPort, dstPort, dstIP, now.Unix()) {
			m.ObserveConnection(pid, "UDP", srcIP, srcPort, dstIP, dstPort, now)
		}
		if size > 0 && eb != nil {
			eb.recordTraffic(m, protoUDP, srcIP, srcPort, dstIP, dstPort, size, 0, now)
		}
	case 59: // UDPv6 Recv
		if len(b) < 44 || eb == nil {
			return
		}
		size := uint64(binary.LittleEndian.Uint32(b[4:8]))
		if size == 0 {
			return
		}
		daddr := netip.AddrFrom16([16]byte(b[8:24]))
		saddr := netip.AddrFrom16([16]byte(b[24:40]))
		dport := binary.BigEndian.Uint16(b[40:42])
		sport := binary.BigEndian.Uint16(b[42:44])
		eb.recordTraffic(m, protoUDP, daddr, dport, saddr, sport, 0, size, now)
	}
}

// readUTF16Z decodes a NUL-terminated UTF-16LE string with a stack ASCII fast
// path (DNS names and standard system paths are >99% ASCII).
func readUTF16Z(b []byte, off int) (string, int, bool) {
	if off >= len(b) {
		return "", off, false
	}
	var ascii [256]byte
	n := 0
	for i := off; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			return string(ascii[:n]), i + 2, true
		}
		if v < 0x80 && n < len(ascii) {
			ascii[n] = byte(v)
			n++
			continue
		}
		// Fallback to full UTF-16 decode for non-ASCII or very long strings.
		u16 := make([]uint16, n, n+32)
		for j := 0; j < n; j++ {
			u16[j] = uint16(ascii[j])
		}
		u16 = append(u16, v)
		for k := i + 2; k+1 < len(b); k += 2 {
			w := binary.LittleEndian.Uint16(b[k : k+2])
			if w == 0 {
				return string(utf16.Decode(u16)), k + 2, true
			}
			u16 = append(u16, w)
		}
		return "", len(b), false
	}
	return "", len(b), false
}

func handleDNSClientEvent(m *Monitor, id uint16, version uint8, headerPID uint32, b []byte, now time.Time) {
	switch id {
	case 3008:
		qname, off, ok := readUTF16Z(b, 0)
		if !ok || off+16 > len(b) {
			return
		}
		off += 16
		qres, _, ok := readUTF16Z(b, off)
		if !ok {
			return
		}
		m.ObserveDNS(headerPID, qname, extractIPsFromDNSResult(qres), SourceDNSETW, now)
	case 3018, 3020:
		qname, off, ok := readUTF16Z(b, 0)
		if !ok || off+16 > len(b) {
			return
		}
		off += 16
		qres, off, ok := readUTF16Z(b, off)
		if !ok {
			return
		}
		pid := headerPID
		if version >= 1 && off+4 <= len(b) {
			if cpid := binary.LittleEndian.Uint32(b[off : off+4]); cpid > 0 {
				pid = cpid
			}
		}
		m.ObserveDNS(pid, qname, extractIPsFromDNSResult(qres), SourceDNSETW, now)
	}
}

func handleKernelProcessStart(b *windowsETWBackend, m *Monitor, rec *eventRecord, data []byte, now time.Time) {
	if len(data) < 4 {
		return
	}
	pid := binary.LittleEndian.Uint32(data[0:4])
	if pid == 0 {
		return
	}
	imgPath := readTDHStringProperty(rec, propNameImageName)
	if imgPath != "" {
		imgPath = b.ntPathToDosPath(imgPath)
		m.ObserveProcess(pid, filepath.Base(imgPath), imgPath, now)
		return
	}
	name, full := b.QueryProcess(pid)
	if name != "" {
		m.ObserveProcess(pid, name, full, now)
	}
}

func readTDHStringProperty(rec *eventRecord, propName *uint16) string {
	if rec == nil || propName == nil || procTdhGetProperty.Find() != nil {
		return ""
	}
	desc := propertyDataDescriptor{
		PropertyName: uint64(uintptr(unsafe.Pointer(propName))),
		ArrayIndex:   0xFFFFFFFF,
	}
	var buf [1024]byte
	r, _, _ := procTdhGetProperty.Call(
		uintptr(unsafe.Pointer(rec)),
		0,
		0,
		1,
		uintptr(unsafe.Pointer(&desc)),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r != 0 {
		return ""
	}
	s, _, ok := readUTF16Z(buf[:], 0)
	if !ok {
		return ""
	}
	return s
}

func handleNDISPacketEvent(m *Monitor, b []byte) {
	if len(b) < 12 {
		return
	}
	fragSize := int(binary.LittleEndian.Uint32(b[8:12]))
	if fragSize <= 0 || 12+fragSize > len(b) {
		return
	}
	pkt, ok := parseRawPacket(b[12 : 12+fragSize])
	if !ok || len(pkt.Payload) == 0 {
		return
	}

	switch pkt.Proto {
	case protoTCP:
		if len(pkt.Payload) > 43 && pkt.Payload[0] == 0x16 && pkt.Payload[1] == 0x03 && pkt.Payload[5] == 0x01 {
			if sni := parseTLSSNI(pkt.Payload); sni != "" {
				m.sniHits.Add(1)
				m.ObservePacketHost("TCP", pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, sni, SourceSNI, time.Now())
			}
			return
		}
		if host := parseHTTPHost(pkt.Payload); host != "" {
			m.sniHits.Add(1)
			m.ObservePacketHost("TCP", pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, host, SourceHTTP, time.Now())
		}
	case protoUDP:
		if pkt.SrcPort == 53 && len(pkt.Payload) >= 12 {
			if domain, ips := parseDNSResponse(pkt.Payload); domain != "" && len(ips) > 0 {
				m.ObserveDNS(0, domain, ips, SourceUDP53, time.Now())
			}
		}
	}
}

func buildDosDeviceMap() []deviceMapping {
	mask, _, _ := procGetLogicalDrives.Call()
	var out []deviceMapping
	for i := uint(0); i < 26; i++ {
		if mask != 0 && (mask&(1<<i)) == 0 {
			continue
		}
		dos := string([]byte{byte('A' + i), ':'})
		dosUTF16, _ := syscall.UTF16PtrFromString(dos)
		var buf [260]uint16
		n, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(dosUTF16)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		nt := syscall.UTF16ToString(buf[:n])
		if nt != "" {
			out = append(out, deviceMapping{
				ntPrefix:      nt,
				ntPrefixLower: strings.ToLower(nt),
				dosPrefix:     dos,
			})
		}
	}
	return out
}

func (b *windowsETWBackend) ntPathToDosPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, `\??\`) {
		return strings.TrimPrefix(p, `\??\`)
	}
	lower := strings.ToLower(p)
	for _, dm := range b.deviceMap {
		pref := dm.ntPrefixLower
		if len(lower) >= len(pref) && lower[:len(pref)] == pref && (len(lower) == len(pref) || lower[len(pref)] == '\\') {
			return dm.dosPrefix + p[len(dm.ntPrefix):]
		}
	}
	return p
}

func stopETWSession(name string) {
	var p tracePropertiesWithName
	p.Props.Wnode.BufferSize = uint32(unsafe.Sizeof(p))
	p.Props.LoggerNameOffset = uint32(unsafe.Offsetof(p.Name))
	nameUTF16, _ := syscall.UTF16PtrFromString(name)
	procControlTraceW.Call(0, uintptr(unsafe.Pointer(nameUTF16)), uintptr(unsafe.Pointer(&p)), eventTraceControlStop)
}

func startETWSession(name string) (uintptr, error) {
	stopETWSession(name)

	var p tracePropertiesWithName
	p.Props.Wnode.BufferSize = uint32(unsafe.Sizeof(p))
	p.Props.Wnode.Flags = wnodeFlagTracedGUID
	p.Props.Wnode.ClientContext = 1
	p.Props.BufferSize = 128
	p.Props.MinimumBuffers = 8
	p.Props.MaximumBuffers = 64
	p.Props.LogFileMode = eventTraceRealTimeMode
	p.Props.FlushTimer = 1
	p.Props.LoggerNameOffset = uint32(unsafe.Offsetof(p.Name))

	var handle uintptr
	nameUTF16, _ := syscall.UTF16PtrFromString(name)
	r, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(nameUTF16)),
		uintptr(unsafe.Pointer(&p)),
	)
	if r != 0 {
		return 0, fmt.Errorf("StartTraceW 失败 (错误码 %d，需要管理员权限)", r)
	}
	return handle, nil
}

func enableETWProvider(session uintptr, guid *syscall.GUID, controlCode uint32, level uint8, matchAny uint64) error {
	r, _, _ := procEnableTraceEx2.Call(
		session,
		uintptr(unsafe.Pointer(guid)),
		uintptr(controlCode),
		uintptr(level),
		uintptr(matchAny),
		0,
		0,
		0,
	)
	if r != 0 {
		return fmt.Errorf("EnableTraceEx2 失败 (错误码 %d)", r)
	}
	return nil
}
