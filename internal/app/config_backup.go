package app

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	configurationBundleFormat  = "net-router-config"
	configurationBundleVersion = 1
	configurationManifestName  = "manifest.json"
	maxConfigurationFileSize   = 4 * 1024 * 1024
)

var configurationBundleFiles = []string{
	appSettingsFileName,
	schemeFileName,
	routeRulesFileName,
	routingPolicyFileName,
	proxyRoutesFileName,
}

var errNoConfigurationToBackup = errors.New("没有可备份的 Net Router 配置")

type configurationBundleManifest struct {
	Format     string                     `json:"format"`
	Version    int                        `json:"version"`
	CreatedAt  string                     `json:"createdAt"`
	AppVersion string                     `json:"appVersion"`
	// Notice tells whoever opens the archive that credentials were stripped.
	Notice string                     `json:"notice,omitempty"`
	Files  []configurationBundleEntry `json:"files"`
}

type configurationBundleEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

func createConfigurationBundle(root string) ([]byte, error) {
	return createConfigurationBundleForFiles(root, configurationBundleFiles)
}

func createConfigurationBundleForFiles(root string, names []string) ([]byte, error) {
	contents := make(map[string][]byte, len(configurationBundleFiles))
	manifest := configurationBundleManifest{
		Format:     configurationBundleFormat,
		Version:    configurationBundleVersion,
		CreatedAt:  time.Now().Format(time.RFC3339),
		AppVersion: Version,
		Notice:     configurationBundleRedactionNotice,
	}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("读取配置 %s 失败：%w", name, err)
		}
		// Strip credentials before hashing so the manifest, the archive and a
		// restored installation all agree on the redacted content.
		raw = sanitizeConfigurationFile(name, raw)
		if len(raw) > maxConfigurationFileSize {
			return nil, fmt.Errorf("配置文件 %s 超过大小限制", name)
		}
		contents[name] = raw
		sum := sha256.Sum256(raw)
		manifest.Files = append(manifest.Files, configurationBundleEntry{
			Name: name, SHA256: hex.EncodeToString(sum[:]), Size: len(raw),
		})
	}
	if len(contents) == 0 {
		return nil, errNoConfigurationToBackup
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	if err = writeZipEntry(writer, configurationManifestName, manifestRaw); err != nil {
		writer.Close()
		return nil, err
	}
	for _, entry := range manifest.Files {
		if err = writeZipEntry(writer, entry.Name, contents[entry.Name]); err != nil {
			writer.Close()
			return nil, err
		}
	}
	if err = writer.Close(); err != nil {
		return nil, fmt.Errorf("生成配置备份失败：%w", err)
	}
	return output.Bytes(), nil
}

func writeZipEntry(writer *zip.Writer, name string, raw []byte) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0600)
	file, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = file.Write(raw)
	return err
}

func writeConfigurationBundle(root, destination string) error {
	if strings.TrimSpace(destination) == "" {
		return errors.New("备份文件路径为空")
	}
	raw, err := createConfigurationBundle(root)
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(destination, raw)
}

func createConfigurationBackup(root string) (string, error) {
	directory := filepath.Join(root, "backups")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	name := "net-router-config-" + time.Now().Format("20060102-150405") + ".zip"
	path := filepath.Join(directory, name)
	for suffix := 2; ; suffix++ {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		path = filepath.Join(directory,
			fmt.Sprintf("net-router-config-%s-%d.zip", time.Now().Format("20060102-150405"), suffix))
	}
	if err := writeConfigurationBundle(root, path); err != nil {
		return "", err
	}
	return path, nil
}

func latestConfigurationBackupInfo(root string) string {
	entries, err := os.ReadDir(filepath.Join(root, "backups"))
	if err != nil {
		return "尚未创建本地备份"
	}
	var latest os.FileInfo
	var latestPath string
	for _, entry := range entries {
		if entry.IsDir() || strings.ToLower(filepath.Ext(entry.Name())) != ".zip" {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		candidate := filepath.Join(root, "backups", entry.Name())
		if latest == nil || info.ModTime().After(latest.ModTime()) {
			latest, latestPath = info, candidate
		}
	}
	if latest == nil {
		return "尚未创建本地备份"
	}
	return "最近备份：" + latest.ModTime().Format("2006-01-02 15:04:05") + " · " + latestPath
}

func readConfigurationBundle(root, archivePath string) (map[string][]byte, error) {
	info, err := os.Stat(archivePath)
	if err != nil {
		return nil, err
	}
	if info.Size() <= 0 || info.Size() > 32*1024*1024 {
		return nil, errors.New("配置备份文件大小无效")
	}
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, err
	}
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, errors.New("配置备份文件格式无效")
	}
	files := make(map[string][]byte, len(reader.File))
	var manifest configurationBundleManifest
	var manifestFound bool
	for _, file := range reader.File {
		name := filepath.ToSlash(file.Name)
		if name != configurationManifestName && !knownConfigurationFile(name) {
			continue
		}
		if name != filepath.Base(name) || file.FileInfo().IsDir() {
			return nil, errors.New("配置备份包含非法路径")
		}
		if file.UncompressedSize64 > maxConfigurationFileSize {
			return nil, fmt.Errorf("配置备份文件 %s 超过大小限制", name)
		}
		entry, openErr := file.Open()
		if openErr != nil {
			return nil, openErr
		}
		body, readErr := io.ReadAll(io.LimitReader(entry, maxConfigurationFileSize+1))
		closeErr := entry.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(body) > maxConfigurationFileSize {
			return nil, fmt.Errorf("配置备份文件 %s 超过大小限制", name)
		}
		if name == configurationManifestName {
			if manifestFound {
				return nil, errors.New("配置备份包含重复清单")
			}
			if err = json.Unmarshal(body, &manifest); err != nil {
				return nil, errors.New("配置备份清单损坏")
			}
			manifestFound = true
			continue
		}
		if _, exists := files[name]; exists {
			return nil, fmt.Errorf("配置备份包含重复文件 %s", name)
		}
		files[name] = body
	}
	if !manifestFound ||
		manifest.Format != configurationBundleFormat ||
		manifest.Version != configurationBundleVersion {
		return nil, errors.New("不支持的 Net Router 配置备份格式")
	}
	listed := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if !knownConfigurationFile(entry.Name) || listed[entry.Name] {
			return nil, errors.New("配置备份清单包含无效文件")
		}
		body, exists := files[entry.Name]
		if !exists || len(body) != entry.Size {
			return nil, fmt.Errorf("配置备份缺少文件 %s", entry.Name)
		}
		sum := sha256.Sum256(body)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), entry.SHA256) {
			return nil, fmt.Errorf("配置备份文件校验失败：%s", entry.Name)
		}
		listed[entry.Name] = true
	}
	if len(listed) == 0 {
		return nil, errors.New("配置备份中没有配置文件")
	}
	if err = validateStagedConfiguration(root, files); err != nil {
		return nil, err
	}

	if len(files) != len(listed) {
		return nil, errors.New("配置备份包含未列入清单的文件")
	}
	return files, nil
}

func restoreConfigurationBundle(root, archivePath string) (string, error) {
	files, err := readConfigurationBundle(root, archivePath)
	if err != nil {
		return "", err
	}
	return restoreConfigurationFiles(root, files)
}

func restoreConfigurationFiles(root string, files map[string][]byte) (string, error) {
	return restoreConfigurationFilesWithWriter(root, files, storage.WritePrivateFileAtomic)
}

func restoreConfigurationFilesWithWriter(root string, files map[string][]byte, write func(string, []byte) error) (string, error) {
	var err error
	listed := make(map[string]bool, len(files))
	for name := range files {
		listed[name] = true
	}
	safetyBackup, backupErr := createConfigurationBackup(root)
	if backupErr != nil && !errors.Is(backupErr, errNoConfigurationToBackup) {
		return "", fmt.Errorf("创建恢复前安全备份失败：%w", backupErr)
	}
	originals := make(map[string]configurationFileSnapshot, len(listed))
	for _, name := range configurationBundleFiles {
		if !listed[name] {
			continue
		}
		body, readErr := os.ReadFile(filepath.Join(root, name))
		if readErr == nil {
			originals[name] = configurationFileSnapshot{Exists: true, Body: body}
		} else if errors.Is(readErr, os.ErrNotExist) {
			originals[name] = configurationFileSnapshot{}
		} else {
			return safetyBackup, fmt.Errorf("读取恢复前配置 %s 失败：%w", name, readErr)
		}
	}
	written := make([]string, 0, len(listed))
	for _, name := range configurationBundleFiles {
		if !listed[name] {
			continue
		}
		path := filepath.Join(root, name)
		if name == appSettingsFileName {
			invalidateAppSettingsCache(path)
		}
		body := files[name]
		if err = write(path, body); err != nil {
			if name == appSettingsFileName {
				invalidateAppSettingsCache(path)
			}
			rollbackErr := rollbackConfigurationFiles(root, written, originals)
			if rollbackErr != nil {
				return safetyBackup, fmt.Errorf("恢复配置 %s 失败：%w；自动回滚失败：%v；请从安全备份恢复", name, err, rollbackErr)
			}
			return safetyBackup, fmt.Errorf("恢复配置 %s 失败：%w；已自动回滚", name, err)
		}
		if name == appSettingsFileName {
			invalidateAppSettingsCache(path)
		}
		written = append(written, name)
	}
	return safetyBackup, nil
}

type configurationFileSnapshot struct {
	Exists bool
	Body   []byte
}

func rollbackConfigurationFiles(root string, written []string, originals map[string]configurationFileSnapshot) error {
	var rollbackErrs []string
	for index := len(written) - 1; index >= 0; index-- {
		name := written[index]
		original := originals[name]
		path := filepath.Join(root, name)
		if name == appSettingsFileName {
			invalidateAppSettingsCache(path)
		}
		if original.Exists {
			if err := storage.WritePrivateFileAtomic(path, original.Body); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Sprintf("%s: %v", name, err))
			}
			if name == appSettingsFileName {
				invalidateAppSettingsCache(path)
			}
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackErrs = append(rollbackErrs, fmt.Sprintf("%s: %v", name, err))
		}
		if name == appSettingsFileName {
			invalidateAppSettingsCache(path)
		}
	}
	if len(rollbackErrs) > 0 {
		return errors.New(strings.Join(rollbackErrs, "; "))
	}
	return nil

}

func knownConfigurationFile(name string) bool {
	for _, candidate := range configurationBundleFiles {
		if name == candidate {
			return true
		}
	}
	return false
}

func validateStagedConfiguration(root string, files map[string][]byte) error {
	stage, err := os.MkdirTemp(root, ".config-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for name, body := range files {
		if err = os.WriteFile(filepath.Join(stage, name), body, 0600); err != nil {
			return err
		}
	}
	if _, ok := files[appSettingsFileName]; ok {
		if _, err = (AppSettingsStore{Root: stage}).Load(); err != nil {
			return fmt.Errorf("应用设置校验失败：%w", err)
		}
	}
	if _, ok := files[schemeFileName]; ok {
		scheme, loadErr := (SchemeStore{Root: stage}).Load()
		if loadErr != nil {
			return fmt.Errorf("网卡方案校验失败：%w", loadErr)
		}
		if scheme == nil {
			return errors.New("网卡方案校验失败：文件为空")
		}
	}
	if _, ok := files[routeRulesFileName]; ok {
		if _, err = (RouteRuleStore{Root: stage}).Load(); err != nil {
			return fmt.Errorf("访问规则校验失败：%w", err)
		}
	}
	if _, ok := files[routingPolicyFileName]; ok {
		if _, err = (RoutingPolicyStore{Root: stage}).Load(); err != nil {
			return fmt.Errorf("程序与域名分流校验失败：%w", err)
		}
	}
	if body, ok := files[proxyRoutesFileName]; ok {
		var state proxyRouteState
		if json.Unmarshal(body, &state) != nil || state.Version != 1 {
			return errors.New("托管路由校验失败")
		}
	}
	return nil
}
