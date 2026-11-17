package app

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// codePageANSI and codePageOEM name the system code pages. Console tools such
// as ping and netsh write in the OEM code page when their output is
// redirected, not necessarily in the ANSI code page (they differ when the
// "use UTF-8" beta option is enabled).
const (
	codePageANSI      = 0
	codePageOEM       = 1
	mbErrInvalidChars = 0x8
)

// decodeWindowsConsoleText turns text that a native Windows tool wrote into a
// redirected pipe or file into a Go string. The result is always valid UTF-8:
// an unknown encoding degrades to "?" instead of garbling the whole UI.
func decodeWindowsConsoleText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if text, ok := decodeUTF16(raw); ok {
		return text
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(raw) {
		return string(raw)
	}
	for _, codePage := range []uint32{codePageOEM, codePageANSI} {
		if text, ok := decodeCodePage(raw, codePage); ok {
			return text
		}
	}
	return sanitizeConsoleText(string(raw))
}

func decodeUTF16(raw []byte) (string, bool) {
	body := raw
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		body = raw[2:]
	} else if !looksUTF16LE(raw) {
		return "", false
	}
	if len(body)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(body[i*2:])
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\x00"), true
}

// looksUTF16LE detects UTF-16LE without a byte order mark: almost every ASCII
// character then contributes a zero byte at an odd offset.
func looksUTF16LE(raw []byte) bool {
	if len(raw) < 4 || len(raw)%2 != 0 {
		return false
	}
	zerosAtOdd, nonZeroAtOdd := 0, 0
	for i := 1; i < len(raw); i += 2 {
		if raw[i] == 0 {
			zerosAtOdd++
		} else {
			nonZeroAtOdd++
		}
	}
	return zerosAtOdd > 0 && nonZeroAtOdd == 0
}

// decodeCodePage converts with strict error reporting, so a wrong guess is
// rejected instead of producing replacement characters.
func decodeCodePage(raw []byte, codePage uint32) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	size, err := windows.MultiByteToWideChar(codePage, mbErrInvalidChars, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || size <= 0 {
		return "", false
	}
	buf := make([]uint16, size)
	if _, err = windows.MultiByteToWideChar(codePage, mbErrInvalidChars, &raw[0], int32(len(raw)), &buf[0], size); err != nil {
		return "", false
	}
	return strings.TrimRight(windows.UTF16ToString(buf), "\x00"), true
}

// sanitizeConsoleText makes arbitrary bytes safe for display.
func sanitizeConsoleText(text string) string {
	text = strings.ToValidUTF8(text, "?")
	var builder strings.Builder
	for _, r := range text {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			builder.WriteRune(' ')
		case r < 0x20 || r == 0x7F:
			// Drop other control characters.
		default:
			builder.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(builder.String()), " ")
}
