//go:build !darwin

package app

import "net-router/internal/network"

func isDarwinSystemNetwork(network.Network) bool {
	return false
}
