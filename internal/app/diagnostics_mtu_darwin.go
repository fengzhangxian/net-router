//go:build darwin

package app

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// runMTUPing probes path MTU on macOS using `/sbin/ping -D -s <payload> -c 1 -t 2`.
func runMTUPing(ctx context.Context, host string, mtu int) (mtuProbeOutcome, error) {
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return mtuProbeUnreachable, err
	}
	if len(addresses) == 0 {
		return mtuProbeUnreachable, errors.New("no IPv4 address")
	}
	if mtu <= 28 {
		mtu = 29
	}
	payloadSize := mtu - 28
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(pingCtx, "/sbin/ping", "-D", "-c", "1", "-t", "2", "-s", strconv.Itoa(payloadSize), addresses[0].String())
	out, runErr := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return mtuProbeUnreachable, ctx.Err()
	}
	text := strings.ToLower(string(out))
	if runErr == nil {
		return mtuProbeReply, nil
	}
	if strings.Contains(text, "message too long") || strings.Contains(text, "frag needed") || strings.Contains(text, "packet too big") {
		return mtuProbeTooBig, nil
	}
	if strings.Contains(text, "100.0% packet loss") || strings.Contains(text, "request timeout") || pingCtx.Err() == context.DeadlineExceeded {
		return mtuProbeTimeout, nil
	}
	return mtuProbeUnreachable, nil
}
