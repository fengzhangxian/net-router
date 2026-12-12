package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func programRuleKey(program ProgramRule) string {
	if program.Path != "" {
		return strings.ToLower(program.Path)
	}
	return strings.ToLower(program.Process)
}

func programRuleGuards(program ProgramRule, target string) ([]string, error) {
	if err := verifyProgramRule(program); err != nil {
		return nil, err
	}
	if program.Path != "" {
		if strings.ContainsAny(program.Path, ",\r\n") {
			name := filepath.Base(program.Path)
			if strings.ContainsAny(name, ",\r\n") {
				return nil, fmt.Errorf("程序 %s 的路径或文件名包含逗号或换行，无法生成规则", program.Process)
			}
			return []string{"PROCESS-NAME," + name + "," + target}, nil
		}
		return []string{"PROCESS-PATH," + program.Path + "," + target}, nil
	}
	return []string{"PROCESS-NAME," + program.Process + "," + target}, nil
}

func verifyProgramRule(program ProgramRule) error {
	if program.Path == "" {
		return nil
	}
	info, err := os.Stat(program.Path)
	if err != nil || info.IsDir() {
		return fmt.Errorf("程序 %s 的路径不可用：%s", program.Process, program.Path)
	}
	if program.SHA256 != "" {
		actual, hashErr := fileSHA256(program.Path)
		if hashErr != nil {
			return fmt.Errorf("读取程序 %s 哈希失败：%w", program.Process, hashErr)
		}
		if !strings.EqualFold(actual, program.SHA256) {
			return fmt.Errorf("程序 %s 的 SHA-256 不匹配，已拒绝生成规则", program.Process)
		}
	}
	if program.Publisher != "" {
		signer, signerErr := fileSignaturePublisher(program.Path)
		if signerErr != nil {
			return fmt.Errorf("校验程序 %s 的数字签名失败：%w", program.Process, signerErr)
		}
		if !signer.matches(program.Publisher) {
			return fmt.Errorf("程序 %s 的签名发布者 %s 与规则 %q 不匹配", program.Process, signer, program.Publisher)
		}
	}
	return nil
}

type fileIdentity struct {
	volume     uint32
	index      uint64
	size       int64
	lastWrite  int64
	changeTime int64
}

const programVerifyCacheTTL = 10 * time.Minute

type programVerifyEntry struct {
	identity fileIdentity
	value    any
	expires  time.Time
}

type programVerifyCache struct {
	mu      sync.Mutex
	entries map[string]programVerifyEntry
}

func (c *programVerifyCache) get(key string, identity fileIdentity) (any, bool) {
	if age := fileTimeAge(identity.lastWrite); age > -50*time.Millisecond && age < 50*time.Millisecond {
		return nil, false
	}
	if age := fileTimeAge(identity.changeTime); age > -50*time.Millisecond && age < 50*time.Millisecond {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.identity != identity || time.Now().After(entry.expires) {
		return nil, false
	}
	return entry.value, true
}

func (c *programVerifyCache) put(key string, identity fileIdentity, value any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]programVerifyEntry{}
	}
	now := time.Now()
	for k, entry := range c.entries {
		if now.After(entry.expires) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = programVerifyEntry{identity: identity, value: value, expires: now.Add(programVerifyCacheTTL)}
}

var programHashes, programSigners programVerifyCache

// fileSHA256 流式计算哈希，内存占用与文件大小无关。
func fileSHA256(path string) (string, error) {
	file, identity, err := openFileIdentity(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	key := strings.ToLower(path)
	if cached, ok := programHashes.get(key, identity); ok {
		return cached.(string), nil
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, file); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	programHashes.put(key, identity, sum)
	return sum, nil
}

type signaturePublisher struct {
	CommonName   string
	Organization string
	Kind         string
}

func (s signaturePublisher) String() string {
	return fmt.Sprintf("CN=%q O=%q（%s签名）", s.CommonName, s.Organization, s.Kind)
}

func (s signaturePublisher) matches(expected string) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return false
	}
	return (s.CommonName != "" && strings.EqualFold(strings.TrimSpace(s.CommonName), expected)) ||
		(s.Organization != "" && strings.EqualFold(strings.TrimSpace(s.Organization), expected))
}
