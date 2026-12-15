package redact

import (
	"regexp"
	"strings"
	"sync"
)

// benignQueryKeys are query keys whose values stay visible.
// Every other value is replaced. "-" and "_" compare equal.
var benignQueryKeys = map[string]struct{}{
	"page":   {},
	"limit":  {},
	"offset": {},
	"sort":   {},
	"format": {},
	"lang":   {},
	"locale": {},
}

var (
	compileOnce     sync.Once
	userinfoPattern *regexp.Regexp
	embeddedURL     *regexp.Regexp
	headerNameBits  *regexp.Regexp
	// secretPatterns replace a matched credential with Placeholder.
	// Bearer is included so the token is not left beside the scheme word.
	secretPatterns []*regexp.Regexp
)

func compilePatterns() {
	compileOnce.Do(func() {
		userinfoPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
		embeddedURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)
		headerNameBits = regexp.MustCompile(`(?i)(api[-_]?key|token|secret|password|authorization)`)
		secretPatterns = []*regexp.Regexp{
			regexp.MustCompile(`(?i)\bBearer\s+\S+`),
			regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
			regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
			regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
			regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}`),
			regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
			regexp.MustCompile(`\b(?:sk_live|sk_test|rk_live)_[A-Za-z0-9]{16,}\b`),
			regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{10,}`),
			regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
		}
	})
}

func redactText(s string, show bool) string {
	if s == "" {
		return ""
	}
	compilePatterns()
	s = embeddedURL.ReplaceAllStringFunc(s, func(match string) string {
		trimmed := strings.TrimRight(match, ".,;:)")
		return redactURLStructural(trimmed, show) + match[len(trimmed):]
	})
	return applyPatterns(s)
}

func benignQuery(key string) bool {
	key = strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	_, ok := benignQueryKeys[key]
	return ok
}

func applyPatterns(s string) string {
	if s == "" || s == Placeholder {
		return s
	}
	compilePatterns()
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, Placeholder)
	}
	return s
}

func sensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "api-key", "x-auth-token":
		return true
	}
	compilePatterns()
	return headerNameBits.MatchString(name)
}
