//go:build windows

package app

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestStartupTaskStateMatchesExecutableAndDataDir(t *testing.T) {
	startup := WindowsStartup{
		Executable: `D:\Apps\Net Router.exe`,
		DataDir:    `C:\NetRouterData`,
	}
	raw := []byte(fmt.Sprintf(`
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--tray --auto-apply --data-dir %s</Arguments>
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>`, startup.Executable, startup.DataDir, `D:\Apps`))

	enabled, matches, err := startupTaskStateXML(raw, startup)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || !matches {
		t.Fatalf("current task not recognized: enabled=%t matches=%t", enabled, matches)
	}

	other := startup
	other.Executable = `D:\Other\Net Router.exe`
	_, matches, err = startupTaskStateXML(raw, other)
	if err != nil {
		t.Fatal(err)
	}
	if matches {
		t.Fatal("task using another executable was reported as current")
	}
}

func TestDecodeTaskXMLPreservesGBKChinesePaths(t *testing.T) {
	// Skip only when the host Windows code page is not CP936/GBK.
	if decoded, ok := decodeCodePage([]byte{0xb2, 0xe2}, codePageOEM); !ok || decoded != "测" {
		if decodedANSI, okANSI := decodeCodePage([]byte{0xb2, 0xe2}, codePageANSI); !okANSI || decodedANSI != "测" {
			t.Skip("host Windows code page is not CP936/GBK")
		}
	}
	// GBK bytes: "测试目录" = b2 e2 ca d4 c4 bf c2 bc, "用户" = d3 c3 bb a7, "张三" = d5 c5 c8 fd.
	gbkTestDir := []byte{0xb2, 0xe2, 0xca, 0xd4, 0xc4, 0xbf, 0xc2, 0xbc}
	gbkUser := []byte{0xd3, 0xc3, 0xbb, 0xa7}
	gbkZhangSan := []byte{0xd5, 0xc5, 0xc8, 0xfd}

	var raw bytes.Buffer
	raw.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	raw.WriteString(`<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">`)
	raw.WriteString(`<Settings><Enabled>true</Enabled></Settings><Actions Context="Author"><Exec><Command>D:\`)
	raw.Write(gbkTestDir)
	raw.WriteString(`\Net Router.exe</Command><Arguments>--tray --auto-apply --data-dir C:\`)
	raw.Write(gbkUser)
	raw.WriteString(`\`)
	raw.Write(gbkZhangSan)
	raw.WriteString(`\NetRouterData</Arguments><WorkingDirectory>D:\`)
	raw.Write(gbkTestDir)
	raw.WriteString(`</WorkingDirectory></Exec></Actions></Task>`)

	decoded, err := decodeTaskXML(raw.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(decoded), '\ufffd') {
		t.Fatalf("decoded XML contains replacement character: %s", string(decoded))
	}
	startup := WindowsStartup{
		Executable: `D:\测试目录\Net Router.exe`,
		DataDir:    `C:\用户\张三\NetRouterData`,
	}
	enabled, matches, err := startupTaskStateXML(raw.Bytes(), startup)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || !matches {
		t.Fatalf("GBK Chinese task path not matched: enabled=%t matches=%t xml=%s", enabled, matches, string(decoded))
	}
}
