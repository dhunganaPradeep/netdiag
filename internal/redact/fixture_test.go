package redact

import (
	"encoding/base64"
	"strings"
)

func githubToken() string {
	return "ghp_" + strings.Repeat("a", 36)
}

func fakeJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"sub":"1"}`)) + "." + enc([]byte(strings.Repeat("x", 16)))
}

func plainSecret() string {
	return "plain" + "secret" + "value"
}
