//go:build darwin

package app

import (
	"context"
	"os/exec"
	"time"

	"net-router/internal/network"
)

func sampleInterfaceTraffic() (map[string]uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-ibn").Output()
	if err != nil {
		return nil, err
	}
	return network.ParseDarwinNetstatBytes(string(out)), nil
}
