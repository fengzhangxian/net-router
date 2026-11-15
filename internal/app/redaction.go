package app

import (
	"encoding/json"

	"net-router/internal/logging"
)

// configurationBundleRedactionNotice is written into the bundle manifest so a
// restored installation explains why the controller secret is empty.
const configurationBundleRedactionNotice = "为保护凭据，备份包已清空控制器密钥并剥离订阅地址中的登录信息和查询参数；恢复后请在设置中重新填写控制器密钥及订阅令牌。"

// sanitizeConfigurationFile removes credentials before a configuration file is
// hashed and written into a bundle. Bundles are used both for exports and for
// the automatic pre-apply history, so this is the single choke point for both
// paths (createConfigurationBundle and createConfigurationBundleForFiles).
//
// Re-marshalling the known struct keeps the emitted document byte-identical to
// what the stores write, so restoring an unchanged snapshot still round-trips
// exactly. Unparsable JSON falls back to text-level redaction: such a file is
// already unusable for restore, and leaking a secret is worse.
func sanitizeConfigurationFile(name string, raw []byte) []byte {
	switch name {
	case appSettingsFileName:
		// Register the live secret here as well, so runtime errors logged during
		// the apply that creates this snapshot are redacted. The authoritative
		// registration point is normalizeAppSettings in app_settings_windows.go.
		rememberControllerSecret(raw)
		var settings AppSettings
		if err := json.Unmarshal(raw, &settings); err != nil {
			return []byte(logging.RedactSecrets(string(raw)))
		}
		// The key stays so the settings schema is intact; the value is blank and
		// the user re-enters it after a restore.
		settings.ControllerSecret = ""
		settings.ProfileOverrides = logging.RedactSecrets(settings.ProfileOverrides)
		return marshalSanitizedConfiguration(settings, raw)
	case schemeFileName:
		var scheme DesktopScheme
		if err := json.Unmarshal(raw, &scheme); err != nil {
			return []byte(logging.RedactSecrets(string(raw)))
		}
		// Subscription URLs stay recognizable (scheme, host, path) so the user can
		// tell which provider a restored plan points at; tokens are dropped.
		scheme.SubscriptionURL = logging.RedactSecrets(scheme.SubscriptionURL)
		for index := range scheme.Subscriptions {
			scheme.Subscriptions[index].URL = logging.RedactSecrets(scheme.Subscriptions[index].URL)
		}
		return marshalSanitizedConfiguration(scheme, raw)
	default:
		return raw
	}
}

func marshalSanitizedConfiguration(value any, original []byte) []byte {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return []byte(logging.RedactSecrets(string(original)))
	}
	return encoded
}

// rememberControllerSecret registers the stored controller secret with the
// logging redactor. One-line call site outside this file's ownership:
// normalizeAppSettings (app_settings_windows.go), right after
// settings.ControllerSecret = strings.TrimSpace(settings.ControllerSecret).
func rememberControllerSecret(raw []byte) {
	var settings AppSettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return
	}
	logging.RememberSecret(settings.ControllerSecret)
}
