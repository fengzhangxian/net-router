package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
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
		// Mihomo splits rules on commas, and a newline would end the rule. A
		// path with either would break the whole runtime, so match by the
		// executable name instead.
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

// fileIdentity 标识文件的一个具体版本。ChangeTime 在内容或元数据被改写时由
// 文件系统更新，普通写入接口无法回拨，用它避免缓存被同大小同修改时间的替换文件命中。
type fileIdentity struct {
	volume     uint32
	index      uint64
	size       int64
	lastWrite  int64
	changeTime int64
}

type fileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	_              uint32
}

func openFileIdentity(path string) (*os.File, fileIdentity, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fileIdentity{}, err
	}
	handle := windows.Handle(file.Fd())
	var byHandle windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(handle, &byHandle); err != nil {
		file.Close()
		return nil, fileIdentity{}, err
	}
	var basic fileBasicInfo
	if err = windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))); err != nil {
		file.Close()
		return nil, fileIdentity{}, err
	}
	return file, fileIdentity{
		volume:     byHandle.VolumeSerialNumber,
		index:      uint64(byHandle.FileIndexHigh)<<32 | uint64(byHandle.FileIndexLow),
		size:       int64(byHandle.FileSizeHigh)<<32 | int64(byHandle.FileSizeLow),
		lastWrite:  basic.LastWriteTime,
		changeTime: basic.ChangeTime,
	}, nil
}

const programVerifyCacheTTL = 10 * time.Minute

type programVerifyEntry struct {
	identity fileIdentity
	value    any
	expires  time.Time
}

// programVerifyCache 让添加规则与随后的配置生成复用同一次哈希/签名结果，
// 文件身份变化或超过 TTL 即重新计算。
type programVerifyCache struct {
	mu      sync.Mutex
	entries map[string]programVerifyEntry
}

func fileTimeAge(ft int64) time.Duration {
	if ft <= 0 {
		return 0
	}
	t := (&windows.Filetime{LowDateTime: uint32(ft), HighDateTime: uint32(uint64(ft) >> 32)}).Nanoseconds()
	return time.Since(time.Unix(0, t))
}

func (c *programVerifyCache) get(key string, identity fileIdentity) (any, bool) {
	// Avoid racy-stat false hits when a file is overwritten with the same size
	// within the same Windows filesystem timestamp tick (~15.6ms), including
	// minor negative clock skew.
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

// matches 要求与签名证书主题的 CN 或 O 完全一致（忽略大小写和首尾空白）。
func (s signaturePublisher) matches(expected string) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return false
	}
	return (s.CommonName != "" && strings.EqualFold(strings.TrimSpace(s.CommonName), expected)) ||
		(s.Organization != "" && strings.EqualFold(strings.TrimSpace(s.Organization), expected))
}

var (
	modWintrust                              = windows.NewLazySystemDLL("wintrust.dll")
	procWTHelperProvDataFromStateData        = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain       = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain         = modWintrust.NewProc("WTHelperGetProvCertFromChain")
	procCryptCATAdminAcquireContext2         = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalogContext   = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromContext       = modWintrust.NewProc("CryptCATCatalogInfoFromContext")
)

type wintrustCatalogInfo struct {
	Size                 uint32
	CatalogVersion       uint32
	CatalogFilePath      *uint16
	MemberTag            *uint16
	MemberFilePath       *uint16
	MemberFile           windows.Handle
	CalculatedFileHash   *byte
	CalculatedFileHashSz uint32
	CatalogContext       uintptr
	CatAdmin             windows.Handle
}

type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

type cryptProviderCert struct {
	Size uint32
	Cert *windows.CertContext
}

// fileSignaturePublisher 用 WinVerifyTrust 校验文件的 Authenticode 签名，
// 文件没有嵌入签名时再查系统目录签名（Windows 自带程序大多属于这种），
// 校验通过后返回签名证书的主题名称。不吊销联网检查，避免离线时卡住。
func fileSignaturePublisher(path string) (signaturePublisher, error) {
	file, identity, err := openFileIdentity(path)
	if err != nil {
		return signaturePublisher{}, err
	}
	defer file.Close()
	key := strings.ToLower(path)
	if cached, ok := programSigners.get(key, identity); ok {
		return cached.(signaturePublisher), nil
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return signaturePublisher{}, err
	}
	signer, embeddedErr := verifyEmbeddedSignature(pathPtr, windows.Handle(file.Fd()))
	if embeddedErr != nil {
		if !errors.Is(embeddedErr, windows.Errno(windows.TRUST_E_NOSIGNATURE)) {
			return signaturePublisher{}, fmt.Errorf("签名无效或不受信任：%w", embeddedErr)
		}
		var catalogErr error
		signer, catalogErr = verifyCatalogSignature(pathPtr, windows.Handle(file.Fd()))
		if catalogErr != nil {
			return signaturePublisher{}, catalogErr
		}
	}
	programSigners.put(key, identity, signer)
	return signer, nil
}

func baseTrustData(choice uint32, info unsafe.Pointer) *windows.WinTrustData {
	return &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
}

func verifyEmbeddedSignature(path *uint16, handle windows.Handle) (signaturePublisher, error) {
	fileInfo := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: path, File: handle}
	data := baseTrustData(windows.WTD_CHOICE_FILE, unsafe.Pointer(fileInfo))
	return runTrustVerification(data, "嵌入")
}

func verifyCatalogSignature(path *uint16, handle windows.Handle) (signaturePublisher, error) {
	if err := modWintrust.Load(); err != nil {
		return signaturePublisher{}, err
	}
	var lastErr error = errors.New("文件没有数字签名，系统目录中也没有它的签名记录")
	for _, algorithm := range []string{"SHA256", "SHA1"} {
		signer, err := verifyCatalogWithAlgorithm(path, handle, algorithm)
		if err == nil {
			return signer, nil
		}
		if !errors.Is(err, errCatalogNotFound) {
			lastErr = err
		}
	}
	return signaturePublisher{}, lastErr
}

var errCatalogNotFound = errors.New("catalog not found")

func verifyCatalogWithAlgorithm(path *uint16, handle windows.Handle, algorithm string) (signaturePublisher, error) {
	algorithmPtr, _ := windows.UTF16PtrFromString(algorithm)
	var catAdmin windows.Handle
	if r, _, e := procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&catAdmin)), 0, uintptr(unsafe.Pointer(algorithmPtr)), 0, 0); r == 0 {
		return signaturePublisher{}, fmt.Errorf("打开系统签名目录失败：%w", e)
	}
	defer procCryptCATAdminReleaseContext.Call(uintptr(catAdmin), 0)

	if _, err := windows.Seek(handle, 0, io.SeekStart); err != nil {
		return signaturePublisher{}, err
	}
	hashSize := uint32(64)
	hash := make([]byte, hashSize)
	if r, _, e := procCryptCATAdminCalcHashFromFileHandle2.Call(uintptr(catAdmin), uintptr(handle), uintptr(unsafe.Pointer(&hashSize)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return signaturePublisher{}, fmt.Errorf("计算目录签名哈希失败：%w", e)
	}
	hash = hash[:hashSize]
	catInfo, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(uintptr(catAdmin), uintptr(unsafe.Pointer(&hash[0])), uintptr(hashSize), 0, 0)
	if catInfo == 0 {
		return signaturePublisher{}, errCatalogNotFound
	}
	defer procCryptCATAdminReleaseCatalogContext.Call(uintptr(catAdmin), catInfo, 0)
	info := catalogInfo{Size: uint32(unsafe.Sizeof(catalogInfo{}))}
	if r, _, e := procCryptCATCatalogInfoFromContext.Call(catInfo, uintptr(unsafe.Pointer(&info)), 0); r == 0 {
		return signaturePublisher{}, fmt.Errorf("读取签名目录信息失败：%w", e)
	}
	tag, _ := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	member := &wintrustCatalogInfo{
		Size:                 uint32(unsafe.Sizeof(wintrustCatalogInfo{})),
		CatalogFilePath:      &info.CatalogFile[0],
		MemberTag:            tag,
		MemberFilePath:       path,
		MemberFile:           handle,
		CalculatedFileHash:   &hash[0],
		CalculatedFileHashSz: hashSize,
		CatAdmin:             catAdmin,
	}
	return runTrustVerification(baseTrustData(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(member)), "系统目录")
}

func runTrustVerification(data *windows.WinTrustData, kind string) (signaturePublisher, error) {
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	}()
	if verifyErr != nil {
		return signaturePublisher{}, verifyErr
	}
	cert, err := signerCertificate(data.StateData)
	if err != nil {
		return signaturePublisher{}, err
	}
	return signaturePublisher{
		CommonName:   certificateAttribute(cert, "2.5.4.3"),
		Organization: certificateAttribute(cert, "2.5.4.10"),
		Kind:         kind,
	}, nil
}

func signerCertificate(state windows.Handle) (*windows.CertContext, error) {
	provData, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if provData == 0 {
		return nil, errors.New("读取签名数据失败")
	}
	signer, _, _ := procWTHelperGetProvSignerFromChain.Call(provData, 0, 0, 0)
	if signer == 0 {
		return nil, errors.New("读取签名者失败")
	}
	provCert, _, _ := procWTHelperGetProvCertFromChain.Call(signer, 0)
	if provCert == 0 {
		return nil, errors.New("读取签名证书失败")
	}
	// provCert 指向 WinTrust 状态中的非 Go 内存，在 STATEACTION_CLOSE 前一直有效。
	cert := (*(**cryptProviderCert)(unsafe.Pointer(&provCert))).Cert
	if cert == nil {
		return nil, errors.New("签名证书为空")
	}
	return cert, nil
}

func certificateAttribute(cert *windows.CertContext, oid string) string {
	oidPtr, err := windows.BytePtrFromString(oid)
	if err != nil {
		return ""
	}
	size := windows.CertGetNameString(cert, windows.CERT_NAME_ATTR_TYPE, 0, unsafe.Pointer(oidPtr), nil, 0)
	if size <= 1 {
		return ""
	}
	buffer := make([]uint16, size)
	windows.CertGetNameString(cert, windows.CERT_NAME_ATTR_TYPE, 0, unsafe.Pointer(oidPtr), &buffer[0], size)
	return windows.UTF16ToString(buffer)
}
