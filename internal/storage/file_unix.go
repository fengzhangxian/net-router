//go:build darwin || linux

package storage

import (
	"os"
	"path/filepath"
)

// ReplaceFile atomically replaces target with source on POSIX filesystems.
func ReplaceFile(source, target string) error {
	return os.Rename(source, target)
}

func WritePrivateFileAtomic(path string, raw []byte) error {
	return writePrivateFile(path, raw, true)
}

func WritePrivateFileFast(path string, raw []byte) error {
	return writePrivateFile(path, raw, false)
}

func writePrivateFile(path string, raw []byte, durable bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".net-router-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err = temp.Chmod(0600); err == nil {
		_, err = temp.Write(raw)
	}
	if err == nil && durable {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
