package main

import (
	"encoding/binary"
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
