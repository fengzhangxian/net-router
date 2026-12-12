package app

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"
)

const startupTaskName = "NetRouter-AutoApply"

func newPlatformStartup(executable, dataDir string) Startup {
	return WindowsStartup{Executable: executable, DataDir: dataDir}
}

func platformStartupOwnedBy(executable, dataDir string) (bool, error) {
	return startupTaskOwnedBy(WindowsStartup{Executable: executable, DataDir: dataDir})
}

type WindowsStartup struct {
	Executable string
	DataDir    string
}

func (s WindowsStartup) Command() string {
	return windows.EscapeArg(s.Executable) + " --tray --data-dir " + windows.EscapeArg(s.DataDir)
}

func (s WindowsStartup) Enabled() (bool, error) {
	raw, exists, err := s.readTaskXML()
	if err != nil || !exists {
		return false, err
	}
	enabled, _, err := startupTaskStateXML(raw, s)
	return enabled, err
}

func (s WindowsStartup) readTaskXML() ([]byte, bool, error) {
	return queryStartupTask()
}

// startupTaskOwnedBy reports whether the shared startup task points at this
// executable and data directory, so cleanup never removes another copy's task.
func startupTaskOwnedBy(startup WindowsStartup) (bool, error) {
	raw, exists, err := startup.readTaskXML()
	if err != nil || !exists {
		return false, err
	}
	_, matches, err := startupTaskStateXML(raw, startup)
	return matches, err
}

func startupTaskEnabledXML(raw []byte) (bool, error) {
	enabled, _, err := startupTaskStateXML(raw, WindowsStartup{})
	return enabled, err
}

func startupTaskStateXML(raw []byte, startup WindowsStartup) (bool, bool, error) {
	raw, err := decodeTaskXML(raw)
	if err != nil {
		return false, false, err
	}
	var task struct {
		XMLName xml.Name `xml:"Task"`
		Enabled *bool    `xml:"Settings>Enabled"`
		Command string   `xml:"Actions>Exec>Command"`
		Args    string   `xml:"Actions>Exec>Arguments"`
		WorkDir string   `xml:"Actions>Exec>WorkingDirectory"`
	}
	if err := xml.Unmarshal(raw, &task); err != nil {
		return false, false, fmt.Errorf("读取开机启动状态失败：%w", err)
	}
	enabled := task.Enabled == nil || *task.Enabled
	if startup.Executable == "" && startup.DataDir == "" {
		return enabled, false, nil
	}
	dataArg := windows.EscapeArg(startup.DataDir)
	expectedArgs := "--tray --data-dir " + dataArg
	legacyArgs := "--tray --auto-apply --data-dir " + dataArg
	matches := task.Command != "" &&
		strings.EqualFold(filepath.Clean(task.Command), filepath.Clean(startup.Executable)) &&
		(task.Args == expectedArgs || task.Args == legacyArgs) &&
		strings.EqualFold(filepath.Clean(task.WorkDir), filepath.Clean(filepath.Dir(startup.Executable)))
	return enabled, matches, nil
}

// decodeTaskXML turns schtasks output into UTF-8 text that encoding/xml can
// read. Non-UTF-16 bytes are decoded through decodeWindowsConsoleText so local
// code-page paths (for example Chinese usernames) survive without U+FFFD.
func decodeTaskXML(raw []byte) ([]byte, error) {
	if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) || (len(raw) > 1 && raw[1] == 0) {
		raw = bytes.TrimPrefix(raw, []byte{0xff, 0xfe})
		if len(raw)%2 != 0 {
			return nil, errors.New("计划任务 XML 编码不完整")
		}
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		raw = []byte(string(utf16.Decode(units)))
	} else {
		raw = []byte(decodeWindowsConsoleText(raw))
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	return bytes.ReplaceAll(raw, []byte("UTF-16"), []byte("UTF-8")), nil
}

// startupTaskUserID returns the account the task was registered for. A task
// created for the elevation account instead of the signed-in user must be
// rebuilt, so the caller cannot treat a matching command line as final.
func startupTaskUserID(raw []byte) string {
	text, err := decodeTaskXML(raw)
	if err != nil {
		return ""
	}
	var task struct {
		XMLName xml.Name `xml:"Task"`
		UserID  string   `xml:"Principals>Principal>UserId"`
	}
	if xml.Unmarshal(text, &task) != nil {
		return ""
	}
	return strings.TrimSpace(task.UserID)
}

func (s WindowsStartup) SetEnabled(enabled bool) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return ErrElevationRequired
	}
	if !enabled {
		return deleteStartupTask()
	}
	raw, exists, err := s.readTaskXML()
	if err != nil {
		return err
	}
	if exists {
		currentlyEnabled, matches, parseErr := startupTaskStateXML(raw, s)
		if parseErr != nil {
			return parseErr
		}
		if matches {
			// A task registered for the elevation account instead of the user who
			// signs in never fires; rebuild it rather than reporting success.
			owner := startupTaskUserID(raw)
			wanted := ""
			if sid := interactiveUserSID(); sid != nil {
				wanted = sid.String()
			}
			if wanted == "" || sameAccount(owner, wanted) {
				if currentlyEnabled {
					return nil
				}
				if err := setStartupTaskEnabled(true); err != nil {
					return err
				}
				return nil
			}
		}
	}
	content, err := s.taskXMLContent()
	if err != nil {
		return err
	}
	return registerStartupTask(s.DataDir, content)
}

func (s WindowsStartup) writeTaskXML() (string, error) {
	content, err := s.taskXMLContent()
	if err != nil {
		return "", err
	}
	return writeTaskXMLFile(s.DataDir, content)
}

// writeTaskXMLFile stores a task definition as UTF-16LE with a byte order mark.
// That is the encoding the Task Scheduler expects for file-based registration.
func writeTaskXMLFile(dataDir, content string) (string, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return "", err
	}
	temp, err := os.CreateTemp(dataDir, ".net-router-task-*.xml")
	if err != nil {
		return "", err
	}
	path := temp.Name()
	units := utf16.Encode([]rune(content))
	raw := make([]byte, 2+len(units)*2)
	binary.LittleEndian.PutUint16(raw[:2], 0xFEFF)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(raw[2+i*2:], unit)
	}
	if _, err = temp.Write(raw); err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

func (s WindowsStartup) taskXMLContent() (string, error) {
	if err := os.MkdirAll(s.DataDir, 0700); err != nil {
		return "", err
	}
	// The task must belong to the user who signs in, not to the account that
	// happened to approve elevation. Otherwise a standard user who elevates
	// with an administrator's credentials gets a task that never fires.
	sid := interactiveUserSID()
	if sid == nil {
		return "", errors.New("读取登录用户 SID 失败")
	}
	esc := xmlText
	content := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Net Router 登录后在管理员权限下自动启动</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + esc(sid.String()) + `</UserId>
      <Delay>PT20S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + esc(sid.String()) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>2</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + esc(s.Executable) + `</Command>
      <Arguments>` + esc("--tray --data-dir "+windows.EscapeArg(s.DataDir)) + `</Arguments>
      <WorkingDirectory>` + esc(filepath.Dir(s.Executable)) + `</WorkingDirectory>
    </Exec>
  </Actions>
</Task>`
	return content, nil
}

// interactiveUserSID returns the SID of the user signed in to this session.
// When elevation switched the process to another account (a standard user
// entering administrator credentials), the process token is not the identity
// that logs on, so the session shell's token is preferred. The console session
// is only a fallback: over RDP, or after a fast user switch, it belongs to a
// different person.
func interactiveUserSID() *windows.SID {
	ownSession := windows.WTSGetActiveConsoleSessionId()
	var processSession uint32
	if windows.ProcessIdToSessionId(uint32(os.Getpid()), &processSession) == nil {
		ownSession = processSession
	}
	if session := ownSession; session != 0xFFFFFFFF {
		if sid := consoleSessionUserSID(session); sid != nil {
			return sid
		}
		// Opening another account's process needs a privilege an elevated
		// administrator token does not enable by default, which is exactly the
		// standard-user-elevation case. The WTS API answers without it.
		if sid := accountNameSID(sessionUserName(session)); sid != nil {
			return sid
		}
	}
	if session := windows.WTSGetActiveConsoleSessionId(); session != 0xFFFFFFFF && session != ownSession {
		if sid := consoleSessionUserSID(session); sid != nil {
			return sid
		}
		if sid := accountNameSID(sessionUserName(session)); sid != nil {
			return sid
		}
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return nil
	}
	return user.User.Sid
}

var (
	wtsapiDLL                      = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformation = wtsapiDLL.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory              = wtsapiDLL.NewProc("WTSFreeMemory")
)

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

// sessionUserName returns "DOMAIN\user" for the session, read through the WTS
// API. It works for another user's session without a process handle, so the
// signed-in account is still identified when elevation switched accounts.
func sessionUserName(sessionID uint32) string {
	if sessionID == 0xFFFFFFFF {
		return ""
	}
	for _, proc := range []*windows.LazyProc{procWTSQuerySessionInformation, procWTSFreeMemory} {
		if err := proc.Find(); err != nil {
			return ""
		}
	}
	query := func(class uint32) string {
		var buffer *uint16
		var size uint32
		result, _, _ := procWTSQuerySessionInformation.Call(
			0, uintptr(sessionID), uintptr(class),
			uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&size)),
		)
		if result == 0 || buffer == nil {
			return ""
		}
		defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buffer)))
		return strings.TrimSpace(windows.UTF16PtrToString(buffer))
	}
	name := query(wtsUserName)
	if name == "" {
		return ""
	}
	if domain := query(wtsDomainName); domain != "" {
		return domain + `\` + name
	}
	return name
}

// accountNameSID resolves an account name to its SID.
func accountNameSID(account string) *windows.SID {
	account = strings.TrimSpace(account)
	if account == "" {
		return nil
	}
	name, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return nil
	}
	var sidSize, domainSize uint32
	// The first call only reports the required buffer sizes.
	_ = windows.LookupAccountName(nil, name, nil, &sidSize, nil, &domainSize, nil)
	if sidSize == 0 {
		return nil
	}
	sidBuffer := make([]byte, sidSize)
	var domain []uint16
	var domainPtr *uint16
	if domainSize > 0 {
		domain = make([]uint16, domainSize)
		domainPtr = &domain[0]
	}
	var use uint32
	if err := windows.LookupAccountName(nil, name,
		(*windows.SID)(unsafe.Pointer(&sidBuffer[0])), &sidSize,
		domainPtr, &domainSize, &use); err != nil {
		return nil
	}
	return (*windows.SID)(unsafe.Pointer(&sidBuffer[0]))
}

// consoleSessionUserSID reads the token owner of explorer.exe in the given
// session. Reading another process's token only needs PROCESS_QUERY_LIMITED_
// INFORMATION, unlike WTSQueryUserToken which requires SYSTEM privileges.
func consoleSessionUserSID(sessionID uint32) *windows.SID {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snapshot, &entry); err != nil {
		return nil
	}
	for {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "explorer.exe") {
			var processSession uint32
			if windows.ProcessIdToSessionId(entry.ProcessID, &processSession) == nil && processSession == sessionID {
				if sid := processUserSID(entry.ProcessID); sid != nil {
					return sid
				}
			}
		}
		if err = windows.Process32Next(snapshot, &entry); err != nil {
			return nil
		}
	}
}

func processUserSID(pid uint32) *windows.SID {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err = windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return nil
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return nil
	}
	return user.User.Sid
}

// sameAccount reports whether two principal identifiers name the same account.
// The Task Scheduler may echo either a SID or an account name for the same
// principal, so a plain string comparison would rebuild the task on every
// enable and never converge.
func sameAccount(left, right string) bool {
	left, right = strings.TrimSpace(left), strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	if strings.EqualFold(left, right) {
		return true
	}
	resolve := func(value string) *windows.SID {
		if looksLikeSID(value) {
			sid, err := windows.StringToSid(value)
			if err != nil {
				return nil
			}
			return sid
		}
		return accountNameSID(value)
	}
	leftSID, rightSID := resolve(left), resolve(right)
	if leftSID != nil && rightSID != nil {
		return leftSID.Equals(rightSID)
	}
	// Two names that cannot be resolved must not force a rebuild on every
	// attempt; a SID that cannot be resolved is reported as a different account.
	return leftSID == nil && rightSID == nil && !looksLikeSID(left) && !looksLikeSID(right)
}

func looksLikeSID(value string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(value)), "S-1-")
}

func xmlText(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}
