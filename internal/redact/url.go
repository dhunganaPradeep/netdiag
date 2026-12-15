package redact

import (
	"net/url"
	"strings"
)

// redactURL replaces userinfo, query values, and the fragment,
// then scrubs secret-shaped tokens in whatever text remains.
// show keeps query values except where a token shape matches.
func redactURL(raw string, show bool) string {
	if raw == "" {
		return ""
	}
	return applyPatterns(redactURLStructural(raw, show))
}

func redactURLStructural(raw string, show bool) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return stripUserinfo(raw)
	}
	if u.User != nil {
		u.User = url.User(Placeholder)
	}
	u.RawQuery = redactQuery(u.RawQuery, show)
	if u.Fragment != "" || u.RawFragment != "" {
		u.Fragment = Placeholder
		u.RawFragment = ""
	}
	return u.String()
}

func redactQuery(raw string, show bool) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if show || benignQuery(unescape(key)) {
			decoded := unescape(val)
			scrubbed := applyPatterns(decoded)
			if scrubbed != decoded {
				parts[i] = key + "=" + url.QueryEscape(scrubbed)
			}
			continue
		}
		parts[i] = key + "=" + url.QueryEscape(Placeholder)
	}
	return strings.Join(parts, "&")
}

func unescape(s string) string {
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return decoded
}

func stripUserinfo(raw string) string {
	compilePatterns()
	return userinfoPattern.ReplaceAllString(raw, "${1}"+Placeholder+"@")
}
