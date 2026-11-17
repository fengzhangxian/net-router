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

// A profile labelled differently from the network it joins must still resolve
// to that network: importers and deployment tools set the profile name freely,
// and the settings only know the SSID.
func TestParseProfileSSIDUsesDeclaredNetwork(t *testing.T) {
	raw := []byte(`<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Company Wi-Fi</name>
	<SSIDConfig>
		<SSID>
			<hex>436F72704E6574</hex>
			<name>CorpNet</name>
		</SSID>
		<nonBroadcast>false</nonBroadcast>
	</SSIDConfig>
	<connectionType>ESS</connectionType>
</WLANProfile>`)
	ssid, ok := parseProfileSSID(raw)
	if !ok || ssid != "CorpNet" {
		t.Fatalf("declared SSID = %q %t", ssid, ok)
	}
}

// Profiles whose SSID is not valid text carry only the hex form.
func TestParseProfileSSIDDecodesHex(t *testing.T) {
	raw := []byte(`<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
	<name>Imported</name>
	<SSIDConfig><SSID><hex>486F6D652D3547</hex></SSID></SSIDConfig>
</WLANProfile>`)
	ssid, ok := parseProfileSSID(raw)
	if !ok || ssid != "Home-5G" {
		t.Fatalf("hex SSID = %q %t", ssid, ok)
	}
}

func TestParseProfileSSIDRejectsIncompleteProfiles(t *testing.T) {
	for name, raw := range map[string]string{
		"damaged":      `<WLANProfile><SSIDConfig>`,
		"no SSID":      `<WLANProfile><name>Only a label</name></WLANProfile>`,
		"empty":        `<WLANProfile><SSIDConfig><SSID><name></name><hex></hex></SSID></SSIDConfig></WLANProfile>`,
		"bad hex":      `<WLANProfile><SSIDConfig><SSID><hex>XYZ</hex></SSID></SSIDConfig></WLANProfile>`,
		"empty string": ``,
	} {
		if ssid, ok := parseProfileSSID([]byte(raw)); ok {
			t.Fatalf("%s: unexpected SSID %q", name, ssid)
		}
	}
}

// A profile label that is the network name is taken before any profile is
// read, so the common case costs one listing.
func TestMatchProfileNamePrefersLabel(t *testing.T) {
	if got, ok := matchProfileName(0, [16]byte{}, "CorpNet", []string{"corpnet", "CorpNet"}); !ok || got != "CorpNet" {
		t.Fatalf("exact label = %q %t", got, ok)
	}
	if got, ok := matchProfileName(0, [16]byte{}, "CorpNet", []string{"Net Router Home", "CORPNET"}); !ok || got != "CORPNET" {
		t.Fatalf("folded label = %q %t", got, ok)
	}
	if got, ok := matchProfileName(0, [16]byte{}, "CorpNet", []string{"Net Router Home"}); ok {
		t.Fatalf("an unrelated label was chosen: %q", got)
	}
}
