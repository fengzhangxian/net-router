package app

import (
 "strings"
 "testing"
 "time"
)

func TestProxySelectionTimelineRecordsOnlyObservedChanges(t *testing.T) {
 var state networkRecoveryState
 now:=time.Now()
 state.observeSelections(now,map[string]string{"default":"node-a"})
 state.observeSelections(now,map[string]string{"default":"node-a"})
 if len(state.snapshot())!=0 {t.Fatal("initial or unchanged selection recorded as switch")}
 state.observeSelections(now,map[string]string{"default":"node-b"})
 events:=state.snapshot()
 if len(events)!=1 || !strings.Contains(events[0].Reason,"node-a → node-b") || !strings.Contains(events[0].Reason,"原因未知") {t.Fatalf("unexpected event: %+v",events)}
}

func TestNetworkFingerprintIncludesDHCPAndDNSChanges(t *testing.T) {
 snapshot:=fixture()
 scheme:=DesktopScheme{Mode:"split",WiredID:snapshot.Adapters[0].ID,WifiID:snapshot.Adapters[1].ID}
 before:=networkFingerprint(scheme,snapshot,"split","")
 snapshot.Adapters[0].DNS=[]string{"192.0.2.53"}
 afterDNS:=networkFingerprint(scheme,snapshot,"split","")
 if before==afterDNS {t.Fatal("DNS change not detected")}
 snapshot.Adapters[0].Addresses=[]string{"192.0.2.42/24"}
 if afterDNS==networkFingerprint(scheme,snapshot,"split","") {t.Fatal("DHCP address change not detected")}
}
