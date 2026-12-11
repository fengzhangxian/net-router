package storage

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"time"
)

const (
	replaceFileAttempts = 6
	replaceFileBackoff  = 15 * time.Millisecond
)

func ReplaceFile(source, target string) error {
	return replaceFileFlags(source, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func replaceFileFast(source, target string) error {
	return replaceFileFlags(source, target, windows.MOVEFILE_REPLACE_EXISTING)
}

func replaceFileFlags(source, target string, flags uint32) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < replaceFileAttempts; attempt++ {
		err = windows.MoveFileEx(from, to, flags)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		if attempt+1 < replaceFileAttempts {
			time.Sleep(replaceFileBackoff)
		}
	}
	return err
}

func WritePrivateFileAtomic(path string, raw []byte) error {
	return writePrivateFile(path, raw, true)
}

// WritePrivateFileFast performs an atomic temp+rename without FlushFileBuffers
// or MOVEFILE_WRITE_THROUGH. Use for transient caches, intermediate journal
// updates, and staging backups where crash-durable fsync per file is unnecessary.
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
	if durable {
		return ReplaceFile(tempPath, path)
	}
	return replaceFileFast(tempPath, path)
}
