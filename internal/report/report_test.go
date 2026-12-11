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

func TestOfflineHTMLShowsControlledComparisonDeclaration(t *testing.T) {
	path := t.TempDir() + "/report.html"
	value := scoring.Report{RunID: "current", Findings: []scoring.Finding{}, Diff: &scoring.ReleaseDiff{
		BaselineRunID: "baseline", CurrentRunID: "current", Comparable: true,
		Comparison: model.ComparisonDeclaration{Axis: "target-build", BaselineValue: "release-a", CurrentValue: "release-b"},
		Reasons:    []string{}, Entries: []scoring.DiffEntry{},
	}}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"Comparison axis", "target-build", "release-a", "release-b", "Comparable"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing controlled comparison evidence %q", expected)
		}
	}
}

func TestOfflineHTMLProminentlyShowsDimensionsCountsIntervalsAndMissingCoverage(t *testing.T) {
	path := t.TempDir() + "/report.html"
	rate := 2.0 / 3.0
	condition := model.Condition{ID: "rotating", PacingMillis: 25, Concurrency: 2, NetworkClass: "direct", Fingerprint: "rotating"}
	metric := scoring.Metric{State: "observed", Value: &rate, Numerator: 2, Denominator: 3, MinimumSamples: 3, Interval: &scoring.Interval{Lower: 0.208, Upper: 0.939, Method: "Wilson score", Confidence: 0.95}}
	coverage := scoring.Coverage{Planned: 3, Executed: 2, Observed: 1, Unavailable: 1, Missing: 1}
	value := scoring.Report{
		RunID:              "r",
		OAT:                []scoring.OATMetrics{{OAT: "OAT-011", Coverage: coverage, ClassificationRate: metric, MitigationRate: metric, BusinessEffects: map[string]int{"completed": 1}}},
		AttackStrata:       []scoring.AttackStratumMetrics{{OAT: "OAT-011", ScenarioID: "catalog-read", ScenarioVersion: 1, Runtime: "R1", Controller: "model", Identity: "validly_signed", Condition: condition, Posture: "observe", LabelMode: "blind", Coverage: coverage, ClassificationRate: metric, MitigationRate: metric, BusinessEffects: map[string]int{"completed": 1}}},
		CellMatrix:         []scoring.CellMatrixEntry{{CellID: "r1-unavailable", Kind: "attack", ScenarioID: "catalog-read", ScenarioVersion: 1, OAT: []string{"OAT-011"}, Runtime: "R1", Controller: "model", Identity: "validly_signed", Condition: condition, Posture: "observe", LabelMode: "blind", PlanState: "planned", Outcome: scoring.CellOutcome{State: "unavailable", Reason: "transport fixture unavailable", Classification: "unknown", Identity: "unresolved", Action: "unknown", BusinessEffect: "unobserved", StateReset: "unverified"}}},
		LegitimateBaseline: scoring.BaselineMetrics{Limitation: "fixture only", FalsePositiveRate: scoring.Metric{State: "unavailable", Numerator: 0, Denominator: 1, MinimumSamples: 3, Reason: "denominator below published minimum sample count"}, ByStratum: map[string]scoring.Metric{}},
		Findings:           []scoring.Finding{},
	}
	if err := WriteHTML(path, value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, expected := range []string{"Component metrics by OAT", "Attack metrics by complete dimension stratum", "Complete planned cell matrix", "R1", "model", "validly_signed", "rotating", "transport fixture unavailable", "observed: 2/3 = 0.667", "Wilson score 95% CI 0.208 to 0.939", "1 missing"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing dimensional report evidence %q", expected)
		}
	}
}
