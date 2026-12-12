//go:build darwin

package app

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"net-router/internal/network"
)

func forwardingInterfaceMissing(err error) bool {
	return errors.Is(err, errForwardingInterfaceNotFound) ||
		errors.Is(err, network.ErrIPv6InterfaceNotFound)
}

// physicalForwarding reports macOS IPv4 forwarding state. macOS keeps
// net.inet.ip.forwarding=0 by default and does not suffer from per-NIC Windows
// TUN forwarding reentry, so reads return current sysctl state and writes are safe no-ops.
func physicalForwarding(id string, set *bool) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, errForwardingInterfaceNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding").Output()
	if err != nil {
		return false, nil
	}
	enabled := strings.TrimSpace(string(out)) == "1"
	return enabled, nil
}
