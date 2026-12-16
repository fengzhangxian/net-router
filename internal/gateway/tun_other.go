//go:build !windows

package gateway

import "errors"

type tunDataPlane struct{}

func startTUNDataPlane(_ Config, _ *Engine) (*tunDataPlane, error) {
	return nil, errors.New("高优先级透明网关当前仅支持 Windows")
}

func (dp *tunDataPlane) LUID() uint64       { return 0 }
func (dp *tunDataPlane) RepairRoutes() error { return nil }
func (dp *tunDataPlane) Close()             {}
