//go:build !windows

package app

import "errors"

func copyTextToClipboard(string) error {
	return errors.New("当前系统暂不支持快捷复制")
}
