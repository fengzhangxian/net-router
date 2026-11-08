package app

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// codePageANSI asks the conversion API for the ANSI code page of the current
// system, which is what console tools use when their output is redirected.
const codePageANSI = 0

// decodeWindowsConsoleText turns text that a native Windows tool wrote into a
// redirected pipe or file into a Go string. Tools such as netsh write in the
// ANSI code page unless they emit UTF-16, so decoding explicitly keeps error
// messages readable and lets keyword checks work on non-English systems.
func decodeWindowsConsoleText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		body := raw[2:]
		if len(body)%2 == 0 {
			units := make([]uint16, len(body)/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(body[i*2:])
			}
			return string(utf16.Decode(units))
		}
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(raw) {
		return string(raw)
	}
	size, err := windows.MultiByteToWideChar(codePageANSI, 0, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || size <= 0 {
		return string(raw)
	}
	buf := make([]uint16, size)
	if _, err = windows.MultiByteToWideChar(codePageANSI, 0, &raw[0], int32(len(raw)), &buf[0], size); err != nil {
		return string(raw)
	}
	return strings.TrimRight(windows.UTF16ToString(buf), "\x00")
}
