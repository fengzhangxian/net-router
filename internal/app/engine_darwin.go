//go:build darwin

package app

import "net-router/internal/network"

func isDarwinSystemNetwork(n network.Network) bool {
	_, ok := n.(network.DarwinNetwork)
	return ok
}
