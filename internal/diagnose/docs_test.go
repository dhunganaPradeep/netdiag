package diagnose

import (
	"os"
	"strings"
	"testing"
)

func TestDocsCoverCodes(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../docs/interpreting-failures.md")
	if err != nil {
		t.Fatal(err)
	}
	text := "\n" + string(body)
	for _, code := range Codes() {
		if !strings.Contains(text, "\n### "+code+"\n") && !strings.Contains(text, "\n## "+code+"\n") {
			t.Errorf("missing section for %s", code)
		}
	}
}
