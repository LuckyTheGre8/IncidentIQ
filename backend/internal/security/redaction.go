package security

import (
	"regexp"
	"strings"
)

const RedactedPlaceholder = "[REDACTED]"

var (
	bearerPattern   = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]+`)
	urlCredPattern  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s/@]+:)([^@\s/]+)(@)`)
	kvSecretPattern = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|bearer)[a-z0-9_.-]*)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	tokenPrefixRe   = regexp.MustCompile(`\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})\b`)
)

var sensitiveMapKeys = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"cookie",
	"api_key",
	"apikey",
	"dsn",
	"database_url",
	"credential",
	"private_key",
}

// RedactText masks common secret patterns in untrusted text before logging or model submission.
func RedactText(input string) string {
	if input == "" {
		return ""
	}
	out := bearerPattern.ReplaceAllString(input, "${1}"+RedactedPlaceholder)
	out = urlCredPattern.ReplaceAllString(out, "${1}"+RedactedPlaceholder+"${3}")
	out = kvSecretPattern.ReplaceAllString(out, "${1}${2}"+RedactedPlaceholder)
	out = tokenPrefixRe.ReplaceAllString(out, RedactedPlaceholder)
	return out
}

// RedactMap returns a copy of m with sensitive keys and secret values masked.
func RedactMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			out[k] = RedactedPlaceholder
			continue
		}
		out[k] = RedactText(v)
	}
	return out
}

// IsSensitiveKey reports whether a field or label name commonly holds credentials.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, frag := range sensitiveMapKeys {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}
