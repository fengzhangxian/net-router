package app

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"net-router/internal/network"
)

func forwardingInterfaceMissing(err error) bool {
	return errors.Is(err, errForwardingInterfaceNotFound) ||
		errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, network.ErrIPv6InterfaceNotFound)
}

func physicalForwarding(id string, set *bool) (bool, error) {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false, fmt.Errorf("%w：%w", errForwardingInterfaceNotFound, err)
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return false, fmt.Errorf("%w：%w", errForwardingInterfaceNotFound, err)
		}
		return false, err
	}
	old := row.ForwardingEnabled
	if set != nil && old != *set {
		row.ForwardingEnabled = *set
		row.SitePrefixLength = 0
		if err = row.Set(); err != nil {
			return old, err
		}
	}
	return old, nil
}
