package app

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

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

func fileTimeAge(ft int64) time.Duration {
	if ft <= 0 {
		return 0
	}
	t := (&windows.Filetime{LowDateTime: uint32(ft), HighDateTime: uint32(uint64(ft) >> 32)}).Nanoseconds()
	return time.Since(time.Unix(0, t))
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
