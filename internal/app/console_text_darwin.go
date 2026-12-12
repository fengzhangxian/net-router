//go:build darwin

package app

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	codePageANSI = 0
	codePageOEM  = 1
)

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
	return strings.ToValidUTF8(string(raw), "?")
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

func decodeCodePage(_ []byte, _ uint32) (string, bool) {
	return "", false
}
