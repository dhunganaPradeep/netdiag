package redirect

import (
	"net/url"
	"testing"
)

func TestNormalize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "default https port", raw: "https://Example.COM/a", want: "https://example.com/a"},
		{name: "explicit default port", raw: "https://example.com:443/a", want: "https://example.com/a"},
		{name: "custom port", raw: "https://example.com:8443/a", want: "https://example.com:8443/a"},
		{name: "empty path", raw: "http://example.com", want: "http://example.com/"},
		{name: "query kept", raw: "https://example.com/a?token=secret", want: "https://example.com/a?token=secret"},
		{name: "userinfo kept", raw: "https://user:s3cret@example.com/a", want: "https://user:s3cret@example.com/a"}, //nolint:gosec // G101 fixture must stay in the normalized URL
		{name: "fragment dropped", raw: "https://example.com/a?x=1#frag", want: "https://example.com/a?x=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := Normalize(u); got != tt.want {
				t.Fatalf("Normalize() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestObserveLoop(t *testing.T) {
	t.Parallel()
	first, err := url.Parse("https://example.com/a?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	again, err := url.Parse("https://example.com:443/a?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	other, err := url.Parse("https://example.com/a?token=other")
	if err != nil {
		t.Fatal(err)
	}
	var tr Track
	if tr.Observe(first) {
		t.Fatal("first URL reported as a loop")
	}
	if !tr.Observe(again) {
		t.Fatal("same URL with an explicit default port was not a loop")
	}
	if tr.Observe(other) {
		t.Fatal("a different query was treated as a loop")
	}
}

func TestCrossOrigin(t *testing.T) {
	t.Parallel()
	parse := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	same := parse("https://example.com/a")
	path := parse("https://example.com/b")
	www := parse("https://www.example.com/a")
	port := parse("https://example.com:8443/a")
	plain := parse("http://example.com/a")
	if CrossOrigin(same, path) {
		t.Fatal("a path change is the same origin")
	}
	if !CrossOrigin(same, www) || !CrossOrigin(same, port) || !CrossOrigin(same, plain) {
		t.Fatal("host, port, or scheme change should be cross-origin")
	}
}
