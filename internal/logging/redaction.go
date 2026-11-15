package logging

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// RedactionOutputLimit caps how much of a redacted log detail is persisted.
// Controller responses and wrapped errors can echo whole request bodies, so
// every log line built from untrusted text must stay bounded.
const RedactionOutputLimit = 256

const secretPlaceholder = "<secret>"

// Short values are ignored on purpose: registering a two character secret
// would rewrite ordinary words in every log line, destroying diagnostics.
const minRememberedSecretBytes = 6

const maxRememberedSecrets = 64

var (
	urlPattern                = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^\s"'<>]+`)
	authorizationPattern      = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:bearer\s+|basic\s+)?[^\s,;"']+`)
	bearerPattern             = regexp.MustCompile(`(?i)\b(bearer)\s+[a-z0-9._~+/=\-]{4,}`)
	secretAssignmentPattern   = regexp.MustCompile(`(?i)("?(?:[a-z0-9_.\-]*(?:secret|password|passwd|token|api[_-]?key)|secret)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)`)
	rememberedSecretRegistry  = struct {
		sync.RWMutex
		values []string
	}{}
)

// RememberSecret registers a credential so RedactSensitive can strip it from
// arbitrary text even when it appears without a recognizable key. Values that
// are empty or too short to redact safely are ignored. Safe for concurrent use.
func RememberSecret(value string) {
	value = strings.TrimSpace(value)
	if len(value) < minRememberedSecretBytes {
		return
	}
	rememberedSecretRegistry.Lock()
	defer rememberedSecretRegistry.Unlock()
	for _, existing := range rememberedSecretRegistry.values {
		if existing == value {
			return
		}
	}
	rememberedSecretRegistry.values = append(rememberedSecretRegistry.values, value)
	// Longest first so a secret that contains another registered value is
	// replaced as a whole instead of leaving a fragment behind.
	sort.Slice(rememberedSecretRegistry.values, func(i, j int) bool {
		return len(rememberedSecretRegistry.values[i]) > len(rememberedSecretRegistry.values[j])
	})
	if len(rememberedSecretRegistry.values) > maxRememberedSecrets {
		rememberedSecretRegistry.values = rememberedSecretRegistry.values[:maxRememberedSecrets]
	}
}

func rememberedSecrets() []string {
	rememberedSecretRegistry.RLock()
	defer rememberedSecretRegistry.RUnlock()
	if len(rememberedSecretRegistry.values) == 0 {
		return nil
	}
	values := make([]string, len(rememberedSecretRegistry.values))
	copy(values, rememberedSecretRegistry.values)
	return values
}

// RedactSensitive prepares untrusted text for a log line or journal entry:
// registered secrets, Authorization headers, bearer tokens, secret/password/
// token assignments and URL credentials are replaced, whitespace is collapsed
// to one line, and the result is truncated to RedactionOutputLimit bytes.
func RedactSensitive(text string) string {
	if text == "" {
		return ""
	}
	text = RedactSecrets(text)
	text = strings.Join(strings.Fields(text), " ")
	return truncateUTF8(text, RedactionOutputLimit)
}

// RedactSecrets applies the same credential replacements as RedactSensitive
// without collapsing whitespace or truncating. Use it for structured content
// (for example a configuration JSON document) where line breaks and length
// carry meaning.
func RedactSecrets(text string) string {
	if text == "" {
		return ""
	}
	for _, secret := range rememberedSecrets() {
		text = strings.ReplaceAll(text, secret, secretPlaceholder)
	}
	text = authorizationPattern.ReplaceAllString(text, "${1}"+secretPlaceholder)
	text = bearerPattern.ReplaceAllString(text, "${1} "+secretPlaceholder)
	// URLs are stripped before key/value assignments: replacing the query value
	// first would leave a "<secret>" fragment behind the truncated URL.
	text = urlPattern.ReplaceAllStringFunc(text, redactURL)
	text = secretAssignmentPattern.ReplaceAllString(text, "${1}"+secretPlaceholder)
	return text
}

// redactURL keeps scheme, host and path so a failure still points at the right
// endpoint, and drops userinfo, query and fragment, which is where subscription
// tokens and controller credentials usually live.
func redactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return "<url>"
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.Path
}

func truncateUTF8(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	const ellipsis = "…"
	cut := limit - len(ellipsis)
	if cut < 0 {
		cut = 0
	}
	prefix := text[:cut]
	for len(prefix) > 0 && !utf8.ValidString(prefix) {
		prefix = prefix[:len(prefix)-1]
	}
	return prefix + ellipsis
}
