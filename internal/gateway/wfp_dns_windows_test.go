//go:build windows && (amd64 || arm64)

package gateway

import (
	"testing"
	"unsafe"
)

func TestWFPDNSStructABIAmd64(t *testing.T) {
	if got := unsafe.Sizeof(wfpDisplayData0{}); got != 16 {
		t.Fatalf("wfpDisplayData0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(wfpByteBlob{}); got != 16 {
		t.Fatalf("wfpByteBlob size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(wfpValue0{}); got != 16 {
		t.Fatalf("wfpValue0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(wfpFilterCondition0{}); got != 40 {
		t.Fatalf("wfpFilterCondition0 size = %d, want 40", got)
	}
	if got := unsafe.Sizeof(wfpSession0{}); got != 72 {
		t.Fatalf("wfpSession0 size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(wfpProvider0{}); got != 64 {
		t.Fatalf("wfpProvider0 size = %d, want 64", got)
	}
	if got := unsafe.Sizeof(wfpSublayer0{}); got != 72 {
		t.Fatalf("wfpSublayer0 size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(wfpFilter0{}); got != 200 {
		t.Fatalf("wfpFilter0 size = %d, want 200", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.action); got != 128 {
		t.Fatalf("wfpFilter0.action offset = %d, want 128", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.providerContextKey); got != 152 {
		t.Fatalf("wfpFilter0.providerContextKey offset = %d, want 152", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.filterID); got != 176 {
		t.Fatalf("wfpFilter0.filterID offset = %d, want 176", got)
	}
	if got := unsafe.Offsetof(wfpFilter0{}.effectiveWeight); got != 184 {
		t.Fatalf("wfpFilter0.effectiveWeight offset = %d, want 184", got)
	}
}
