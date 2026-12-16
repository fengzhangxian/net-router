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

func init() {
	newMTUProbeSessionHook = newWindowsMTUProbeSession
}

// newWindowsMTUProbeSession resolves the IPv4 target and opens one ICMP handle
// to be reused across all MTU probe steps instead of per-probe lookup + open/close.
func newWindowsMTUProbeSession(ctx context.Context, host string) (func(context.Context, string, int) (mtuProbeOutcome, error), func(), error) {
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, nil, err
	}
	if len(addresses) == 0 {
		return nil, nil, errors.New("no IPv4 address")
	}
	ip4 := addresses[0].To4()
	if ip4 == nil {
		return nil, nil, errors.New("no IPv4 address")
	}
	create, closeHandle, send := procIcmpCreateFile, procIcmpCloseHandle, procIcmpSendEcho2
	for _, proc := range []*windows.LazyProc{create, closeHandle, send} {
		if err := proc.Find(); err != nil {
			return nil, nil, err
		}
	}
	handle, _, err := create.Call()
	if handle == ^uintptr(0) {
		return nil, nil, err
	}
	destAddr := uintptr(binary.LittleEndian.Uint32(ip4))
	var payloadBuf, replyBuf []byte
	probe := func(pctx context.Context, _ string, mtu int) (mtuProbeOutcome, error) {
		if err := pctx.Err(); err != nil {
			return mtuProbeUnreachable, err
		}
		timeout := 1500 * time.Millisecond
		if deadline, ok := pctx.Deadline(); ok && time.Until(deadline) < timeout {
			timeout = time.Until(deadline)
		}
		if timeout <= 0 {
			return mtuProbeUnreachable, context.DeadlineExceeded
		}
		if mtu <= 28 {
			mtu = 29
		}
		payloadSize := mtu - 28
		if cap(payloadBuf) < payloadSize {
			payloadBuf = make([]byte, payloadSize)
		} else {
			payloadBuf = payloadBuf[:payloadSize]
		}
		// IcmpSendEcho2 requires room for ICMP_ECHO_REPLY + payload + 8 bytes
		// (ICMP error message) + IO_STATUS_BLOCK (16 bytes on 64-bit Windows).
		replySize := int(unsafe.Sizeof(icmpEchoReply{})) + payloadSize + 8 + 16
		if cap(replyBuf) < replySize {
			replyBuf = make([]byte, replySize)
		} else {
			replyBuf = replyBuf[:replySize]
		}
		options := icmpIPOptions{TTL: 128, Flags: 2} // IP_FLAG_DF
		count, _, callErr := send.Call(handle, 0, 0, 0,
			destAddr,
			uintptr(unsafe.Pointer(&payloadBuf[0])), uintptr(payloadSize),
			uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&replyBuf[0])),
			uintptr(replySize), uintptr(max(1, int(timeout/time.Millisecond))))
		if err := pctx.Err(); err != nil {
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
		return classifyMTUStatus((*icmpEchoReply)(unsafe.Pointer(&replyBuf[0])).Status), nil
	}
	closeFn := func() {
		_, _, _ = closeHandle.Call(handle)
	}
	return probe, closeFn, nil
}

// IcmpSendEcho2 returns IP_STATUS values, independent of console language.
func runMTUPing(ctx context.Context, host string, mtu int) (mtuProbeOutcome, error) {
	probe, closeFn, err := newWindowsMTUProbeSession(ctx, host)
	if err != nil {
		return mtuProbeUnreachable, err
	}
	defer closeFn()
	return probe(ctx, host, mtu)
}
