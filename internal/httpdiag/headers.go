package httpdiag

import (
	"errors"
	"strings"
)

const (
	// MethodGET is the default request method.
	MethodGET = "GET"
	// MethodHEAD requests headers without a body.
	MethodHEAD = "HEAD"
)

// Header is one header name and value. Request headers come from -H.
// Response headers in Details are the allowlist only.
type Header struct {
	// Name is the field name. Recorded response headers use the canonical form.
	Name string `json:"name"`
	// Value is the field value. Response values are clipped.
	Value string `json:"value"`
}

// ParseHeader splits raw as "Name: value". The error does not include raw.
func ParseHeader(raw string) (Header, error) {
	name, value, ok := strings.Cut(raw, ":")
	if !ok || strings.TrimSpace(name) == "" || strings.ContainsAny(value, "\r\n") {
		return Header{}, errors.New("invalid header")
	}
	name = strings.TrimSpace(name)
	if !validToken(name) {
		return Header{}, errors.New("invalid header")
	}
	return Header{Name: name, Value: strings.TrimSpace(value)}, nil
}

// ValidateMethod accepts GET and HEAD, ignoring case. An empty string is GET.
// The error does not include method.
func ValidateMethod(method string) (string, error) {
	if method == "" {
		return MethodGET, nil
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m != MethodGET && m != MethodHEAD {
		return "", errors.New("invalid method")
	}
	return m, nil
}

func validToken(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isTchar(name[i]) {
			return false
		}
	}
	return true
}

func isTchar(c byte) bool {
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
