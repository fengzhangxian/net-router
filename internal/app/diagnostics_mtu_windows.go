package app

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type icmpIPOptions struct {
	TTL, TOS, Flags, OptionsSize uint8
	OptionsData                  uintptr
}

type icmpEchoReply struct {
	Address, Status, RoundTripTime uint32
	DataSize, Reserved             uint16
	Data                           uintptr
	Options                        icmpIPOptions
}

var (
	mtuIphlpapiDLL      = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = mtuIphlpapiDLL.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = mtuIphlpapiDLL.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2   = mtuIphlpapiDLL.NewProc("IcmpSendEcho2")
)

// IcmpSendEcho2 returns IP_STATUS values, independent of console language.
func runMTUPing(ctx context.Context, host string, mtu int) (mtuProbeOutcome, error) {
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return mtuProbeUnreachable, err
	}
	if len(addresses) == 0 {
		return mtuProbeUnreachable, errors.New("no IPv4 address")
	}
	create, closeHandle, send := procIcmpCreateFile, procIcmpCloseHandle, procIcmpSendEcho2
	for _, proc := range []*windows.LazyProc{create, closeHandle, send} {
		if err := proc.Find(); err != nil {
			return mtuProbeUnreachable, err
		}
	}
	handle, _, err := create.Call()
	if handle == ^uintptr(0) {
		return mtuProbeUnreachable, err
	}
	defer closeHandle.Call(handle)
	if err := ctx.Err(); err != nil {
		return mtuProbeUnreachable, err
	}
	timeout := 1500 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return mtuProbeUnreachable, context.DeadlineExceeded
	}
	if mtu <= 28 {
		mtu = 29
	}
	ip4 := addresses[0].To4()
	if ip4 == nil {
		return mtuProbeUnreachable, errors.New("no IPv4 address")
	}
	payload := make([]byte, mtu-28)
	// IcmpSendEcho2 requires room for ICMP_ECHO_REPLY + payload + 8 bytes
	// (ICMP error message) + IO_STATUS_BLOCK (16 bytes on 64-bit Windows).
	reply := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(payload)+8+16)
	options := icmpIPOptions{TTL: 128, Flags: 2} // IP_FLAG_DF
	count, _, callErr := send.Call(handle, 0, 0, 0,
		uintptr(binary.LittleEndian.Uint32(ip4)),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)), uintptr(max(1, int(timeout/time.Millisecond))))
	if err := ctx.Err(); err != nil {
		return mtuProbeUnreachable, err
	}
	if count == 0 {
		var code syscall.Errno
		if errors.As(callErr, &code) {
			outcome := classifyMTUStatus(uint32(code))
			if outcome == mtuProbeTimeout || outcome == mtuProbeTooBig {
				return outcome, nil
			}
		}
		return mtuProbeUnreachable, callErr
	}
	return classifyMTUStatus((*icmpEchoReply)(unsafe.Pointer(&reply[0])).Status), nil
}
