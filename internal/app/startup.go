package app

import "errors"

var ErrElevationRequired = errors.New("配置系统网络与开机任务需要管理员授权")

type Startup interface {
	Enabled() (bool, error)
	SetEnabled(bool) error
}
