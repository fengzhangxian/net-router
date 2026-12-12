package app

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestDecodeWindowsConsoleText(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "utf8", raw: []byte("Access is denied"), want: "Access is denied"},
		{name: "empty", raw: nil, want: ""},
	}
	for _, tc := range cases {
		if got := decodeWindowsConsoleText(tc.raw); got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}

	// GBK bytes for "位置权限", as netsh prints on Chinese Windows before the
	// caller converts them. Always verify explicit CP936 decoding, and also
	// verify system default decoding on Chinese-locale Windows hosts.
	gbk := []byte{0xCE, 0xBB, 0xD6, 0xC3, 0xC8, 0xA8, 0xCF, 0xDE}
	if cp936, ok := decodeCodePage(gbk, 936); !ok || cp936 != "位置权限" {
		t.Fatalf("CP936 decode mismatch: ok=%t got=%q", ok, cp936)
	}
	decoded := decodeWindowsConsoleText(gbk)
	if decoded == string(gbk) {
		t.Fatalf("non-UTF8 bytes were returned raw: %q", decoded)
	}
	if ansi, ok := decodeCodePage(gbk, codePageANSI); ok && ansi == "位置权限" && !strings.ContainsRune(decoded, '权') {
		t.Fatalf("GBK text was not decoded on Chinese host: %q", decoded)
	}

	document := "<?xml version=\"1.0\"?><Task /> 中文"
	units := utf16.Encode([]rune(document))
	raw := []byte{0xFF, 0xFE}
	for _, unit := range units {
		raw = binary.LittleEndian.AppendUint16(raw, unit)
	}
	if got := decodeWindowsConsoleText(raw); got != document {
		t.Fatalf("UTF-16 decode mismatch: %q", got)
	}
}

func TestContainsTaskXML(t *testing.T) {
	document := `<?xml version="1.0" encoding="UTF-16"?><Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"></Task>`
	if !containsTaskXML([]byte(document)) {
		t.Fatal("UTF-8 task XML not detected")
	}
	units := utf16.Encode([]rune(document))
	raw := []byte{0xFF, 0xFE}
	for _, unit := range units {
		raw = binary.LittleEndian.AppendUint16(raw, unit)
	}
	if !containsTaskXML(raw) {
		t.Fatal("UTF-16 task XML not detected")
	}
	if containsTaskXML([]byte("ERROR: The system cannot find the file specified.")) {
		t.Fatal("error output detected as task XML")
	}
}
