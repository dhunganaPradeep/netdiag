package report_test

import (
	"strings"
)

func githubToken() string {
	return "ghp_" + strings.Repeat("a", 36)
}
