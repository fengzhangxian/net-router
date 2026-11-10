package app

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProgramRulePathDerivesProcessAndEmitsProcessPath(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "Demo App.exe")
	if err := os.WriteFile(executable, []byte("demo"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := normalizeProgramRules([]ProgramRule{{Path: executable, Mode: "direct", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Process != "Demo App.exe" || rules[0].Path != executable {
		t.Fatalf("rules = %+v", rules)
	}
	guards, err := programRuleGuards(rules[0], "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	if len(guards) != 1 || !strings.HasPrefix(guards[0], "PROCESS-PATH,"+executable+",DIRECT") {
		t.Fatalf("guards = %v", guards)
	}
}

func TestProgramRuleHashMismatchIsRejected(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(executable, []byte("demo"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("other"))
	rule := ProgramRule{Process: "app.exe", Path: executable, SHA256: hex.EncodeToString(sum[:]), Mode: "direct", Enabled: true}
	if err := verifyProgramRule(rule); err == nil {
		t.Fatal("hash mismatch was accepted")
	}
	good := sha256.Sum256([]byte("demo"))
	rule.SHA256 = hex.EncodeToString(good[:])
	if err := verifyProgramRule(rule); err != nil {
		t.Fatalf("matching hash rejected: %v", err)
	}
}

func TestProgramRuleRejectsRelativePathAndMissingProcess(t *testing.T) {
	if _, err := normalizeProgramRules([]ProgramRule{{Path: `relative\app.exe`}}); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := normalizeProgramRules([]ProgramRule{{Process: "a.exe", SHA256: strings.Repeat("a", 64)}}); err == nil {
		t.Fatal("hash without path accepted")
	}
}

func TestProgramRuleHashFollowsFileChanges(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(executable, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := fileSHA256(executable)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(executable, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := fileSHA256(executable)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("other"))
	if first == second || second != hex.EncodeToString(want[:]) {
		t.Fatalf("hash not refreshed: first=%s second=%s", first, second)
	}
}

func TestProgramRulePublisherRejectsUnsignedFile(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(executable, []byte("MZ not really signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	rule := ProgramRule{Process: "fake.exe", Path: executable, Publisher: "Microsoft Corporation", Mode: "direct", Enabled: true}
	if err := verifyProgramRule(rule); err == nil {
		t.Fatal("unsigned file accepted as Microsoft")
	}
}

func signedSystemBinary(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", name)
	if _, err := os.Stat(path); err != nil {
		t.Skipf("%s not present", path)
	}
	return path
}

func TestProgramRulePublisherVerifiesCatalogSignature(t *testing.T) {
	path := signedSystemBinary(t, "notepad.exe")
	signer, err := fileSignaturePublisher(path)
	if err != nil {
		t.Fatalf("catalog signature not verified: %v", err)
	}
	if !signer.matches("Microsoft Corporation") || !signer.matches("microsoft windows") {
		t.Fatalf("unexpected signer %s", signer)
	}
	for _, partial := range []string{"Microsoft", "Corporation", "soft Corp", ""} {
		if signer.matches(partial) {
			t.Fatalf("partial publisher %q accepted", partial)
		}
	}
	rule := ProgramRule{Process: "notepad.exe", Path: path, Publisher: "Microsoft", Mode: "direct", Enabled: true}
	if err = verifyProgramRule(rule); err == nil {
		t.Fatal("substring publisher accepted")
	}
	rule.Publisher = "Microsoft Corporation"
	if err = verifyProgramRule(rule); err != nil {
		t.Fatalf("matching publisher rejected: %v", err)
	}
}

func TestProgramRulePublisherVerifiesEmbeddedSignature(t *testing.T) {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "dotnet", "dotnet.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Git", "cmd", "git.exe"),
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		signer, err := fileSignaturePublisher(path)
		if err != nil {
			t.Fatalf("embedded signature of %s not verified: %v", path, err)
		}
		if signer.Kind != "嵌入" || signer.CommonName == "" {
			t.Fatalf("unexpected signer for %s: %s", path, signer)
		}
		return
	}
	t.Skip("no Authenticode-signed sample binary found")
}

func TestProgramRulePublisherRejectsTamperedCopy(t *testing.T) {
	source := signedSystemBinary(t, "notepad.exe")
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0xff
	copyPath := filepath.Join(t.TempDir(), "notepad.exe")
	if err = os.WriteFile(copyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = fileSignaturePublisher(copyPath); err == nil {
		t.Fatal("tampered copy accepted")
	}
}
