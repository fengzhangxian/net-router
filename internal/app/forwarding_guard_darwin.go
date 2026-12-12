//go:build darwin

package app

import (
	"errors"
	"strings"

	"net-router/internal/network"
)

func forwardingInterfaceMissing(err error) bool {
	return errors.Is(err, errForwardingInterfaceNotFound) ||
		errors.Is(err, network.ErrIPv6InterfaceNotFound)
}

// physicalForwarding is a no-op on macOS: macOS does not suffer from per-NIC
// Windows TUN forwarding reentry, and global net.inet.ip.forwarding may be
// legitimately enabled by local virtualization or VPN runtimes. Returning false
// for reads matches the no-op write behavior and avoids false readback
// mismatches during configuration apply.
func physicalForwarding(id string, _ *bool) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, errForwardingInterfaceNotFound
	}
	return false, nil
}
