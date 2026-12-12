package assessment

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfflinePresentationPreservesAssessment(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "domains")
	r, err := Build(BuildOptions{InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0),
		InvestigationPath: filepath.Join(root, "commerce-regression-observations.json"),
		WorkflowPath:      filepath.Join(root, "commerce-workflows.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	output := t.TempDir()
	_, html, err := WriteBundle(output, r)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("presentation changed the report")
	}
	data, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, want := range []string{
		"commerce.example.test", r.Headline.Title, r.Issues[0].Impact, r.Issues[0].RetestCondition,
		"data:image/png;base64,", `href="assessment.json" download`, "default-src 'none'", "@media print",
		`value="50" max="100"`, "01 Jan 1970 · 00:00 UTC", "BotRange", "WebDecoy",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"<script", "javascript:", "<iframe", "ZgotmplZ", "<no value>", "@import", "url("} {
		if strings.Contains(page, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	for _, ref := range r.Evidence {
		if !strings.Contains(page, `href="`+ref.BundlePath+`"`) {
			t.Errorf("missing link to %s", ref.ID)
		}
	}
	if strings.Index(page, r.Issues[0].Impact) > strings.Index(page, `id="findings"`) {
		t.Fatal("impact missing from overview")
	}
}

func TestUnknownCoverageAndUntrustedValuesInReport(t *testing.T) {
	r := minimalReport()
	r.Coverage.Workflows = DimensionCoverage{Explanation: "No workflow inventory."}
	r.Headline.Summary = "A & B <img src=x onerror=alert(1)>"
	r.IntegrityErrors = []string{"Digest mismatch <script>bad()</script>"}
	r.Interpretation.Suggestions = []Suggestion{{Text: "<iframe src=untrusted>"}}
	r.Inputs = []InputProvenance{{Role: "discovery", Origin: "https://linked.example.test"}, {Role: "investigation", Origin: "https://primary.example.test"}}
	data, err := renderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	if !strings.Contains(html, "<h1>primary.example.test</h1>") || !strings.Contains(html, "Evidence integrity failed") || !strings.Contains(html, "&lt;iframe") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "&lt;img") {
		t.Fatal("unsafe or missing overview")
	}
	if strings.Contains(html, "<progress") || strings.Contains(html, "<iframe") || strings.Contains(html, "<script") {
		t.Fatal("invented coverage or unsafe markup")
	}
}
