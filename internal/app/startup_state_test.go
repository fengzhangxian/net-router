package app

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"testing"
	"unicode/utf16"
)

func TestStartupTaskHonorsDisabledFlagAndUTF16(t *testing.T) {
	for _, enabled := range []string{"true", "false"} {
		document := `<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>` + enabled + `</Enabled></Settings></Task>`
		units := utf16.Encode([]rune(document))
		raw := []byte{0xff, 0xfe}
		for _, unit := range units {
			raw = binary.LittleEndian.AppendUint16(raw, unit)
		}
		actual, err := startupTaskEnabledXML(raw)
		if err != nil || actual != (enabled == "true") {
			t.Fatalf("enabled=%s actual=%v err=%v", enabled, actual, err)
		}
	}
	if _, err := startupTaskEnabledXML([]byte("invalid")); err == nil {
		t.Fatal("invalid task XML accepted")
	}
}

func TestStartupTaskChineseANSIOutput(t *testing.T) {
	// GBK bytes for 中文, as returned by schtasks on Chinese Windows.
	raw := append([]byte(`<?xml version="1.0" encoding="UTF-16"?><Task><RegistrationInfo><Description>`), 0xd6, 0xd0, 0xce, 0xc4)
	raw = append(raw, []byte(`</Description></RegistrationInfo><Settings><Enabled>true</Enabled></Settings></Task>`)...)
	decoded, err := decodeStartupANSI(raw, 936)
	if err != nil {
		t.Fatal(err)
	}
	if enabled, err := startupTaskEnabledXML(decoded); err != nil || !enabled {
		t.Fatalf("decoded task: enabled=%v err=%v", enabled, err)
	}
	if windows.GetACP() == 936 {
		if enabled, err := startupTaskEnabledXML(raw); err != nil || !enabled {
			t.Fatalf("ANSI task: enabled=%v err=%v", enabled, err)
		}
	}
}

func TestInstalledStartupTaskXMLReadOnly(t *testing.T) {
	raw, err := startupCommand("/Query", "/TN", startupTaskName, "/XML").CombinedOutput()
	if err != nil {
		t.Skip("no installed startup task available")
	}
	enabled, err := startupTaskEnabledXML(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("installed startup task parsed successfully; enabled=%v", enabled)
}
