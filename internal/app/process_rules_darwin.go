//go:build darwin

package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func openFileIdentity(path string) (*os.File, fileIdentity, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fileIdentity{}, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fileIdentity{}, err
	}
	var dev uint32
	var ino uint64
	var mtime, ctime int64
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		dev = uint32(st.Dev)
		ino = st.Ino
		mtime = st.Mtimespec.Nano()
		ctime = st.Ctimespec.Nano()
	} else {
		mtime = info.ModTime().UnixNano()
		ctime = mtime
	}
	return file, fileIdentity{
		volume:     dev,
		index:      ino,
		size:       info.Size(),
		lastWrite:  mtime,
		changeTime: ctime,
	}, nil
}

func fileTimeAge(ns int64) time.Duration {
	if ns <= 0 {
		return 0
	}
	return time.Since(time.Unix(0, ns))
}

// fileSignaturePublisher verifies macOS code signatures via `/usr/bin/codesign`
// and extracts the signing authority (CommonName / Organization).
func fileSignaturePublisher(path string) (signaturePublisher, error) {
	file, identity, err := openFileIdentity(path)
	if err != nil {
		return signaturePublisher{}, err
	}
	_ = file.Close()
	key := strings.ToLower(path)
	if cached, ok := programSigners.get(key, identity); ok {
		return cached.(signaturePublisher), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, verifyErr := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", path).CombinedOutput()
	if verifyErr != nil {
		return signaturePublisher{}, fmt.Errorf("代码签名无效：%s", strings.TrimSpace(string(out)))
	}
	infoOut, infoErr := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", path).CombinedOutput()
	if infoErr != nil {
		return signaturePublisher{}, fmt.Errorf("读取代码签名信息失败：%w", infoErr)
	}
	var authority string
	for _, line := range strings.Split(string(infoOut), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Authority=") {
			authority = strings.TrimSpace(strings.TrimPrefix(trimmed, "Authority="))
			break
		}
	}
	if authority == "" {
		return signaturePublisher{}, errors.New("文件未包含可验证的签名发布者")
	}
	signer := signaturePublisher{
		CommonName:   authority,
		Organization: authority,
		Kind:         "macOS 代码",
	}
	programSigners.put(key, identity, signer)
	return signer, nil
}
