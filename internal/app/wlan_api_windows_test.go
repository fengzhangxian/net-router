package app

import (
	"strings"
	"testing"
)

func TestParseWindowsGUIDAcceptsBracedAndPlainForm(t *testing.T) {
	plain, err := parseWindowsGUID("a34f8c86-ab9b-4133-91f7-27f12b0fe533")
	if err != nil {
		t.Fatal(err)
	}
	braced, err := parseWindowsGUID("{A34F8C86-AB9B-4133-91F7-27F12B0FE533}")
	if err != nil {
		t.Fatal(err)
	}
	if plain != braced {
		t.Fatal("the braced and plain forms parsed differently")
	}
	if got := formatWindowsGUID(plain); !strings.EqualFold(got, "A34F8C86-AB9B-4133-91F7-27F12B0FE533") {
		t.Fatalf("formatted guid = %s", got)
	}
}

func TestParseWindowsGUIDRejectsGarbage(t *testing.T) {
	if _, err := parseWindowsGUID("not-a-guid"); err == nil {
		t.Fatal("a malformed guid was accepted")
	}
}

func TestWlanConnectProfileRejectsMissingInput(t *testing.T) {
	if err := wlanConnectProfile("", "office-wifi"); err == nil {
		t.Fatal("a missing interface guid was accepted")
	}
	if err := wlanConnectProfile("wifi", "  "); err == nil {
		t.Fatal("a missing network name was accepted")
	}
}
