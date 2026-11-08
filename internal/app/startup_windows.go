package app

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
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
	cmd := startupCommand("/Query", "/TN", startupTaskName, "/XML")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return false, nil
		}
		return false, fmt.Errorf("读取计划任务失败：%w", err)
	}
	return startupTaskEnabledXML(raw)
}

func startupTaskEnabledXML(raw []byte) (bool, error) {
	if bytes.HasPrefix(raw, []byte{0xff, 0xfe}) || (len(raw) > 1 && raw[1] == 0) {
		raw = bytes.TrimPrefix(raw, []byte{0xff, 0xfe})
		if len(raw)%2 != 0 {
			return false, errors.New("计划任务 XML 编码不完整")
		}
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(raw[i*2:])
		}
		raw = []byte(string(utf16.Decode(units)))
	}
	if !utf8.Valid(raw) {
		// schtasks emits the active Windows ANSI encoding when stdout is piped,
		// even when the XML declaration says UTF-16.
		decoded, err := decodeStartupANSI(raw, windows.GetACP())
		if err != nil {
			return false, err
		}
		raw = decoded
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	raw = bytes.ReplaceAll(raw, []byte("UTF-16"), []byte("UTF-8"))
	var task struct {
		XMLName xml.Name `xml:"Task"`
		Enabled *bool    `xml:"Settings>Enabled"`
	}
	if err := xml.Unmarshal(raw, &task); err != nil {
		return false, fmt.Errorf("读取开机启动状态失败：%w", err)
	}
	return task.Enabled == nil || *task.Enabled, nil
}

func decodeStartupANSI(raw []byte, codePage uint32) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("开机任务内容为空")
	}
	n, err := windows.MultiByteToWideChar(codePage, 0x00000008, &raw[0], int32(len(raw)), nil, 0)
	if err != nil {
		return nil, fmt.Errorf("解码开机任务失败：%w", err)
	}
	units := make([]uint16, n)
	if _, err := windows.MultiByteToWideChar(codePage, 0x00000008, &raw[0], int32(len(raw)), &units[0], n); err != nil {
		return nil, fmt.Errorf("解码开机任务失败：%w", err)
	}
	return []byte(string(utf16.Decode(units))), nil
}

func (s WindowsStartup) SetEnabled(enabled bool) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return ErrElevationRequired
	}
	if !enabled {
		cmd := startupCommand("/Delete", "/TN", startupTaskName, "/F")
		output, err := cmd.CombinedOutput()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return nil
			}
			return fmt.Errorf("删除计划任务失败：%s", strings.TrimSpace(string(output)))
		}
		return nil
	}
	xmlPath, err := s.writeTaskXML()
	if err != nil {
		return err
	}
	defer os.Remove(xmlPath)
	cmd := startupCommand("/Create", "/TN", startupTaskName, "/XML", xmlPath, "/F")
	if output, runErr := cmd.CombinedOutput(); runErr != nil {
		return fmt.Errorf("创建计划任务失败：%s", strings.TrimSpace(string(output)))
	}
	return nil
}

func startupCommand(args ...string) *exec.Cmd {
	cmd := exec.Command("schtasks.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd
}

func (s WindowsStartup) writeTaskXML() (string, error) {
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
	units := utf16.Encode([]rune(content))
	raw := make([]byte, 2+len(units)*2)
	binary.LittleEndian.PutUint16(raw[:2], 0xFEFF)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(raw[2+i*2:], unit)
	}
	temp, err := os.CreateTemp(s.DataDir, ".net-router-task-*.xml")
	if err != nil {
		return "", err
	}
	path := temp.Name()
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

func xmlText(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}
