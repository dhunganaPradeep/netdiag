package redact

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzURL(f *testing.F) {
	f.Add("user", "password", "example.com", "/a", "page", "1", "password")
	f.Add("", "s3cret-password", "api.example.com", "/v1", "token", "s3cret-password", "")
	f.Add("user", "password", "example.com", "/", "id", "password", "frag")
	f.Fuzz(func(t *testing.T, user, pass, host, path, qk, qv, frag string) {
		if pass == "" || pass == Placeholder {
			return
		}
		if host == "" || strings.ContainsAny(host, " /?#@\\\n\r") || strings.ContainsAny(path, "?\n\r") {
			return
		}
		if strings.ContainsAny(user, "\n\r") || strings.ContainsAny(pass, "\n\r") || strings.ContainsAny(qk, "&=#") {
			return
		}
		u := &url.URL{
			Scheme:   "https",
			Host:     host,
			Path:     path,
			User:     url.UserPassword(user, pass),
			Fragment: frag,
		}
		q := url.Values{}
		q.Set("password", pass)
		if qk != "" {
			q.Set(qk, qv)
		}
		u.RawQuery = q.Encode()
		built := u.String()
		parsedIn, err := url.Parse(built)
		if err != nil || parsedIn.User == nil {
			return
		}
		gotPass, ok := parsedIn.User.Password()
		if !ok || gotPass != pass {
			return
		}
		out := redactURL(built, false)
		parsed, err := url.Parse(out)
		if err != nil {
			t.Fatalf("redacted URL did not parse: %v\n%s", err, out)
		}
		if parsed.User != nil {
			if parsed.User.Username() == pass {
				t.Fatalf("username still holds the password: %s", out)
			}
			if p, has := parsed.User.Password(); has && p == pass {
				t.Fatalf("password survived in userinfo: %s", out)
			}
		}
		if parsed.Fragment == pass {
			t.Fatalf("password survived in fragment: %s", out)
		}
		values, err := url.ParseQuery(parsed.RawQuery)
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		if values.Get("password") == pass {
			t.Fatalf("password survived in query: %s", out)
		}
		if qk != "" && !benignQuery(qk) && qv != "" && qv != Placeholder && values.Get(qk) == qv {
			t.Fatalf("unlisted query value survived: %s", out)
		}
	})
}
