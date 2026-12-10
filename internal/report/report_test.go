package report

import (
	"os"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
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

func TestOfflineHTMLProvidesEscapedCopyableReplayCommand(t *testing.T) {
	path := t.TempDir() + "/report.html"
	value := scoring.Report{RunID: "r", Findings: []scoring.Finding{{Fingerprint: "fingerprint", Evidence: []model.EvidenceSummary{{Kind: "finding-private", Path: `runs/a <b>/private.enc.json`}}}}}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `botrange replay &#34;runs/a &lt;b&gt;/private.enc.json&#34;`) {
		t.Fatalf("copyable replay command missing or unsafe: %s", text)
	}
	if strings.Contains(text, "botrange://") || strings.Contains(text, "onclick=") {
		t.Fatal("report must not include a process-launching handler")
	}
}

func TestOfflineHTMLShowsDiscoveryCoverage(t *testing.T) {
	path := t.TempDir() + "/report.html"
	value := scoring.Report{RunID: "r", Findings: []scoring.Finding{}, Discovery: &model.DiscoveryPlan{NonScoring: true, ObservedRoutes: 2, SuppliedRoutes: 1, Selectors: []model.SelectorBinding{{Selector: "public-catalog", State: "bound", MatchedRoutes: []model.RouteBinding{{Path: "/catalog"}}}}}}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"Discovery route coverage", "public-catalog", "Observed routes: 2", "Supplied routes: 1"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing discovery coverage %q", expected)
		}
	}
}

func TestOfflineHTMLShowsOWASPRegistryAndPendingReview(t *testing.T) {
	path := t.TempDir() + "/report.html"
	value := scoring.Report{
		RunID: "r",
		OWASPRegistry: scoring.OWASPRegistryMetadata{
			Schema: "owasp-mapping-registry.v1", Version: "2026.12.10.1", SHA256: strings.Repeat("a", 64),
			ASVSVersion: "5.0.0", APISecurityVersion: "2023", OATOntologyVersion: "fixture", IndependentReview: "pending",
		},
		OWASPEvidence: []scoring.OWASPEvidence{{OAT: "OAT-001", State: "untested"}},
		Findings:      []scoring.Finding{},
	}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"owasp-mapping-registry.v1", "ASVS", "5.0.0", "Independent review", "pending", strings.Repeat("a", 64), "does not establish application-wide compliance"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing registry evidence %q", expected)
		}
	}
}
