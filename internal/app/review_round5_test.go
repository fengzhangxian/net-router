package app

import (
	"testing"
	"unicode/utf8"
)

func TestDecodeConsoleTextFallsBackSafely(t *testing.T) {
	// GBK bytes for "需要拆分" must decode when the OEM page can read them.
	gbk := []byte{0xD0, 0xE8, 0xD2, 0xAA, 0xB2, 0xF0, 0xB7, 0xD6}
	if got := decodeWindowsConsoleText(gbk); got == string(gbk) || !utf8.ValidString(got) {
		t.Fatalf("GBK text not decoded to valid UTF-8: %q", got)
	}
	// Undecodable bytes must never reach the UI as invalid UTF-8.
	garbage := []byte{0x81, 0x20, 0xFF, 0xFE, 0x00, 0x13}
	got := decodeWindowsConsoleText(garbage)
	if !utf8.ValidString(got) {
		t.Fatalf("decode returned invalid UTF-8: %q", got)
	}
}

func TestCompanyDNSFollowsCurrentLineUnlessManual(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].DNS = []string{"192.168.30.1"}
	snapshot.Adapters[1].DNS = []string{"192.168.43.1"}
	scheme := DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN", CompanyDNS: "192.168.30.1"}
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.30.1" {
		t.Fatalf("split fallback dns=%s", got)
	}
	if got := effectiveCompanyDNS(scheme, snapshot, "wifi"); got != "192.168.43.1" {
		t.Fatalf("wifi fallback did not follow the wireless line: %s", got)
	}
	// A different network: the stored office address must not be reused.
	snapshot.Adapters[0].DNS = []string{"192.168.1.1"}
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.1.1" {
		t.Fatalf("fallback did not update after changing networks: %s", got)
	}
	scheme.CompanyDNSManual = true
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.30.1" {
		t.Fatalf("manual fallback dns overridden: %s", got)
	}
}

