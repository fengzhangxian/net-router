//go:build !windows || !amd64

package gateway

import "errors"

func ensureWintunLoaded(_ string) error {
	return errors.New("WinTUN 透明网关当前仅支持 Windows amd64")
}
