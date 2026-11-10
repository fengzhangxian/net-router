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
)

const startupTaskName = "NetRouter-AutoApply"

var ErrElevationRequired = errors.New("配置最高权限开机任务需要管理员授权")

type Startup interface {
	Enabled() (bool, error)
	SetEnabled(bool) error
}

type WindowsStartup struct {
	Executable string
	DataDir    string
}

func (s WindowsStartup) Command() string {
	return windows.EscapeArg(s.Executable) + " --tray --auto-apply --data-dir " + windows.EscapeArg(s.DataDir)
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
	if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) || (len(raw) > 1 && raw[1] == 0) {
		raw = bytes.TrimPrefix(raw, []byte{0xff, 0xfe})
		if len(raw)%2 != 0 {
			return false, false, errors.New("计划任务 XML 编码不完整")
		}
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		raw = []byte(string(utf16.Decode(units)))
	}
	// Only XML structure and the ASCII Enabled value are used. schtasks can
	// emit OEM/ANSI metadata despite a UTF-16 declaration; normalize invalid
	// metadata bytes without guessing a process-dependent code page.
	raw = bytes.ToValidUTF8(raw, []byte{0xef, 0xbf, 0xbd})
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	raw = bytes.ReplaceAll(raw, []byte("UTF-16"), []byte("UTF-8"))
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
	matches := task.Command != "" &&
		strings.EqualFold(filepath.Clean(task.Command), filepath.Clean(startup.Executable)) &&
		task.Args == "--tray --auto-apply --data-dir "+windows.EscapeArg(startup.DataDir) &&
		strings.EqualFold(filepath.Clean(task.WorkDir), filepath.Clean(filepath.Dir(startup.Executable)))
	return enabled, matches, nil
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
			if currentlyEnabled {
				return nil
			}
			if err := setStartupTaskEnabled(true); err != nil {
				return err
			}
			return nil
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
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return "", fmt.Errorf("读取当前用户 SID 失败：%w", err)
	}
	esc := xmlText
	content := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Net Router 登录后启动并在管理员权限下应用已保存的双网卡分流方案</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + esc(user.User.Sid.String()) + `</UserId>
      <Delay>PT20S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + esc(user.User.Sid.String()) + `</UserId>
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
      <Arguments>` + esc("--tray --auto-apply --data-dir "+windows.EscapeArg(s.DataDir)) + `</Arguments>
      <WorkingDirectory>` + esc(filepath.Dir(s.Executable)) + `</WorkingDirectory>
    </Exec>
  </Actions>
</Task>`
	return content, nil
}

func xmlText(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}
