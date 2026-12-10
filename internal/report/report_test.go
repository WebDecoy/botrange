package report

import (
	"os"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/scoring"
)

func TestOfflineHTMLDoesNotExecuteReportContent(t *testing.T) {
	path := t.TempDir() + "/report.html"
	payload := `</pre><script>alert(1)</script><svg onload=alert(2)>`
	value := scoring.Report{RunID: "r", Limitations: []string{payload}, Findings: []scoring.Finding{}}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "<script>alert") || strings.Contains(text, "<svg onload") {
		t.Fatal("target-controlled content was not escaped")
	}
	if !strings.Contains(text, "default-src &#39;none&#39;") && !strings.Contains(text, "default-src 'none'") {
		t.Fatal("restrictive CSP missing")
	}
}
