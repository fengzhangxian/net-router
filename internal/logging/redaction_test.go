package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

const redactionTestSecret = "TEST-SECRET-4b1d"

func TestRedactSensitivePatterns(t *testing.T) {
	RememberSecret(redactionTestSecret)
	cases := []struct {
		name      string
		input     string
		absent    []string
		present   []string
		maxLength int
	}{
		{
			name:    "authorization header",
			input:   "request failed: Authorization: Bearer TEST-TOKEN-9z8y for controller",
			absent:  []string{"TEST-TOKEN-9z8y"},
			present: []string{"Authorization: <secret>", "for controller"},
		},
		{
			name:    "proxy authorization header",
			input:   "Proxy-Authorization: Basic TEST-PROXY-5h6j",
			absent:  []string{"TEST-PROXY-5h6j"},
			present: []string{"Proxy-Authorization: <secret>"},
		},
		{
			name:    "bare bearer token",
			input:   "upstream rejected Bearer TEST-TOKEN-9z8y",
			absent:  []string{"TEST-TOKEN-9z8y"},
			present: []string{"Bearer <secret>"},
		},
		{
			name:    "secret assignment",
			input:   "apply failed secret=TEST-ASSIGN-4k2p",
			absent:  []string{"TEST-ASSIGN-4k2p"},
			present: []string{"secret=<secret>"},
		},
		{
			name:    "json secret field",
			input:   `{"secret":"TEST-JSON-7m3n"}`,
			absent:  []string{"TEST-JSON-7m3n"},
			present: []string{"secret"},
		},
		{
			name:    "url query token",
			input:   "fetch https://sub.example.invalid/api/sub?token=TEST-TOKEN-9z8y failed",
			absent:  []string{"TEST-TOKEN-9z8y", "token=", "name=x"},
			present: []string{"https://sub.example.invalid/api/sub"},
		},
		{
			name:    "url userinfo",
			input:   "dial https://TEST-USER:TEST-PASSWORD@sub.example.invalid/profile",
			absent:  []string{"TEST-USER", "TEST-PASSWORD"},
			present: []string{"https://sub.example.invalid/profile"},
		},
		{
			name:    "registered bare secret",
			input:   "controller returned " + redactionTestSecret + " without a key",
			absent:  []string{redactionTestSecret},
			present: []string{"<secret>"},
		},
		{
			name:    "line breaks collapsed",
			input:   "first line\r\n" + redactionTestSecret + "\nlast line\tend",
			absent:  []string{redactionTestSecret, "\r", "\n", "\t"},
			present: []string{"first line", "last line end"},
		},
		{
			name:      "oversized detail truncated",
			input:     strings.Repeat("oversized-detail-", 600),
			maxLength: RedactionOutputLimit,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := RedactSensitive(testCase.input)
			for _, value := range testCase.absent {
				if strings.Contains(result, value) {
					t.Errorf("redacted text still contains %q: %q", value, result)
				}
			}
			for _, value := range testCase.present {
				if !strings.Contains(result, value) {
					t.Errorf("redacted text lost %q: %q", value, result)
				}
			}
			if testCase.maxLength > 0 && len(result) > testCase.maxLength {
				t.Errorf("redacted text is %d bytes, want at most %d", len(result), testCase.maxLength)
			}
		})
	}
}

func TestRedactSensitiveKeepsValidUTF8WhenTruncating(t *testing.T) {
	result := RedactSensitive(strings.Repeat("中文明细", 500))
	if !utf8.ValidString(result) {
		t.Fatal("truncated redaction split a UTF-8 sequence")
	}
	if len(result) > RedactionOutputLimit {
		t.Fatalf("redacted text is %d bytes", len(result))
	}
}

func TestRedactSecretsKeepsLayoutForStructuredContent(t *testing.T) {
	text := "{\n  \"url\": \"https://user:TEST-PASSWORD@host.invalid/p?token=TEST-TOKEN-9z8y\",\n  \"secret\": \"TEST-ASSIGN-4k2p\"\n}"
	result := RedactSecrets(text)
	if !strings.Contains(result, "\n") {
		t.Error("structured redaction collapsed line breaks")
	}
	for _, leaked := range []string{"TEST-PASSWORD", "TEST-TOKEN-9z8y", "TEST-ASSIGN-4k2p", "token="} {
		if strings.Contains(result, leaked) {
			t.Errorf("structured redaction leaks %q: %s", leaked, result)
		}
	}
	if !strings.Contains(result, "https://host.invalid/p") {
		t.Errorf("structured redaction lost the identifying URL parts: %s", result)
	}
}

func TestRememberSecretIgnoresEmptyAndShortValues(t *testing.T) {
	RememberSecret("")
	RememberSecret("abc")
	if result := RedactSensitive("abc is ordinary text"); result != "abc is ordinary text" {
		t.Fatalf("short value was treated as a secret: %q", result)
	}
}

func TestRememberSecretConcurrentRedaction(t *testing.T) {
	// Run under -race: readers of the registry must not race registrations.
	RememberSecret(redactionTestSecret)
	var wait sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wait.Add(2)
		go func(worker int) {
			defer wait.Done()
			for index := 0; index < 8; index++ {
				// Shorter than redactionTestSecret so the bounded registry keeps
				// evicting these instead of the value the reader asserts on.
				RememberSecret(fmt.Sprintf("TEST-C%02d%02d-9q", worker, index))
			}
		}(worker)
		go func() {
			defer wait.Done()
			for index := 0; index < 50; index++ {
				if result := RedactSensitive("Authorization: Bearer " + redactionTestSecret); strings.Contains(result, redactionTestSecret) {
					t.Errorf("concurrent redaction leaked the secret: %q", result)
					return
				}
			}
		}()
	}
	wait.Wait()
	// The registry is bounded, so assert the newest registration is honored and
	// the bound holds rather than assuming every concurrent value is retained.
	RememberSecret("TEST-FINAL-9q9q")
	if result := RedactSensitive("value TEST-FINAL-9q9q end"); strings.Contains(result, "TEST-FINAL-9q9q") {
		t.Fatalf("registered concurrent secret survived redaction: %q", result)
	}
	if count := len(rememberedSecrets()); count > maxRememberedSecrets {
		t.Fatalf("registry grew past its bound: %d", count)
	}
}

func TestAppendRuntimeLogRedactsCredentials(t *testing.T) {
	root := t.TempDir()
	RememberSecret(redactionTestSecret)
	AppendRuntimeLog(root, "managed DNS failure domain=example.invalid error=Authorization: Bearer "+redactionTestSecret+
		" https://user:TEST-PASSWORD@upstream.invalid/resolve?token=TEST-TOKEN-9z8y")
	raw, err := os.ReadFile(filepath.Join(root, "net-router.log"))
	if err != nil {
		t.Fatal(err)
	}
	logged := string(raw)
	for _, leaked := range []string{redactionTestSecret, "TEST-PASSWORD", "TEST-TOKEN-9z8y", "token="} {
		if strings.Contains(logged, leaked) {
			t.Errorf("runtime log leaks %q: %s", leaked, logged)
		}
	}
	if !strings.Contains(logged, "https://upstream.invalid/resolve") {
		t.Errorf("runtime log lost the upstream identity: %s", logged)
	}
}

func TestRedactURLMasksPathTokensAndKeepsReadablePaths(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		absent  []string
		present []string
	}{
		{
			name:    "subscribe hex token path",
			input:   "fetch https://sub.example.invalid/subscribe/a1b2c3d4e5f60718 failed",
			absent:  []string{"a1b2c3d4e5f60718"},
			present: []string{"https://sub.example.invalid/subscribe/<secret>"},
		},
		{
			name:    "link mixed token path",
			input:   "fetch https://sub.example.invalid/link/AbCdEfGh12345678_-?flag=1",
			absent:  []string{"AbCdEfGh12345678_-", "flag=1"},
			present: []string{"https://sub.example.invalid/link/<secret>"},
		},
		{
			name:    "standalone long mixed token segment",
			input:   "fetch https://sub.example.invalid/custom/Ab12Cd34Ef56Gh78Ij90Kl12/profile",
			absent:  []string{"Ab12Cd34Ef56Gh78Ij90Kl12"},
			present: []string{"https://sub.example.invalid/custom/<secret>/profile"},
		},
		{
			name:    "readable path preserved",
			input:   "resolve https://dns.alidns.com/dns-query and https://example.invalid/normal-readable-documentation-page",
			present: []string{"https://dns.alidns.com/dns-query", "https://example.invalid/normal-readable-documentation-page"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecrets(tc.input)
			for _, bad := range tc.absent {
				if strings.Contains(got, bad) {
					t.Errorf("redacted output leaked %q: %s", bad, got)
				}
			}
			for _, want := range tc.present {
				if !strings.Contains(got, want) {
					t.Errorf("redacted output missing %q: %s", want, got)
				}
			}
		})
	}
}
