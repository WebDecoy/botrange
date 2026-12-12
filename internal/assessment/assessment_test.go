package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestA01ReferenceCase(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "reference")
	report, err := Build(BuildOptions{InvestigationPath: filepath.Join(root, "investigation.json"), InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if report.Headline.Title != "Partial coverage · 0 confirmed weaknesses" {
		t.Fatalf("headline=%q", report.Headline.Title)
	}
	if len(report.Observations) != 3 || len(report.ToolingFailures) != 1 || len(report.Issues) != 0 {
		t.Fatalf("unexpected counts: observations=%d failures=%d issues=%d", len(report.Observations), len(report.ToolingFailures), len(report.Issues))
	}
	if report.Coverage.Workflows.TotalKnown || report.Coverage.Workflows.Percent != nil || !strings.Contains(report.Coverage.Workflows.Explanation, "total unknown") {
		t.Fatalf("workflow denominator was invented: %+v", report.Coverage.Workflows)
	}
	auth, redirects := 0, 0
	for _, observation := range report.Observations {
		if observation.Observed == "authentication_required" {
			auth++
		}
		if observation.Observed == "redirect" {
			redirects++
			if observation.Redirect != "unknown" {
				t.Fatalf("redirect destination inferred: %+v", observation)
			}
		}
		if observation.DetectorEvidence != "unavailable" || observation.BusinessOutcome != "unknown" {
			t.Fatalf("outcome or detector inferred: %+v", observation)
		}
	}
	if auth != 1 || redirects != 2 {
		t.Fatalf("auth=%d redirects=%d", auth, redirects)
	}
	failure := report.ToolingFailures[0]
	if failure.Stage != "tunnel" || failure.Cause != "unproven" || failure.TargetResponseSeen {
		t.Fatalf("failure attributed beyond evidence: %+v", failure)
	}
	output := t.TempDir()
	_, htmlPath, err := WriteBundle(output, report)
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(html)
	for _, expected := range []string{"Partial coverage · 0 confirmed weaknesses", "Authentication is not evidence", "browser could not establish a tunnel", "total unknown"} {
		if !strings.Contains(text, expected) {
			t.Errorf("HTML missing %q", expected)
		}
	}
}

func TestA02HealthyEmptyAndFailureRemainDifferent(t *testing.T) {
	healthy := Report{Coverage: Coverage{Execution: "completed", Routes: DimensionCoverage{Observed: 0, TotalKnown: false, Explanation: "A healthy page loaded and contained no matching routes."}}}
	failure := ClassifyBrowserFailure("failure-one", "run-one", "attempt-one", "proxy tunnel failed", false, []string{"source-one"})
	if healthy.Coverage.Execution != "completed" || failure.Stage != "tunnel" || failure.Category != "tunnel_failure" || failure.LastSuccessfulStage != "browser_startup" || failure.Cause != "unproven" {
		t.Fatalf("healthy empty and failure were not distinct: healthy=%+v failure=%+v", healthy, failure)
	}
	startup := ClassifyBrowserFailure("failure-two", "run-one", "attempt-two", "Chromium executable not installed", false, nil)
	if startup.Stage != "browser_startup" || startup.LastSuccessfulStage != "" {
		t.Fatalf("startup classification=%+v", startup)
	}
}

func TestOfflineHTMLEscapesUntrustedText(t *testing.T) {
	report := minimalReport()
	report.Headline.Summary = `<script>alert("x")</script>`
	output := t.TempDir()
	_, htmlPath, err := WriteBundle(output, report)
	if err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(htmlPath)
	if strings.Contains(string(html), "<script>") || !strings.Contains(string(html), "&lt;script&gt;") {
		t.Fatalf("untrusted HTML was not escaped: %s", html)
	}
}

func TestAssessmentJSONMatchesStrictSchema(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "reference")
	report, err := Build(BuildOptions{InvestigationPath: filepath.Join(root, "investigation.json"), InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	output := t.TempDir()
	jsonPath, _, err := WriteBundle(output, report)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "assessment.v1.schema.json"), jsonPath); err != nil {
		t.Fatal(err)
	}
}

func TestBundledNormalizedObservationFixturesMatchStrictSchema(t *testing.T) {
	schema := filepath.Join("..", "..", "schemas", "assessment-observations.v1.schema.json")
	for _, path := range []string{
		filepath.Join("..", "..", "testdata", "assessment", "reference", "investigation.json"),
		filepath.Join("..", "..", "testdata", "assessment", "domains", "commerce-observations.json"),
		filepath.Join("..", "..", "testdata", "assessment", "domains", "commerce-regression-observations.json"),
		filepath.Join("..", "..", "testdata", "assessment", "domains", "scheduling-observations.json"),
	} {
		if err := schemaio.ValidateFile(schema, path); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

func TestBundledWorkflowFixturesMatchStrictSchema(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "domains")
	schema := filepath.Join("..", "..", "schemas", "assessment-workflows.v1.schema.json")
	for _, name := range []string{"commerce-workflows.yaml", "scheduling-workflows.yaml"} {
		value, _, err := loadWorkflows(filepath.Join(root, name), root)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "workflows.json")
		if err := os.WriteFile(path, data, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile(schema, path); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func minimalReport() Report {
	zero := 0
	return Report{Schema: ReportSchema, AssessmentID: "assessment-0000000000000000", GeneratedAt: time.Unix(1, 0), ToolVersion: "test", Headline: Headline{Title: "Complete coverage · 0 confirmed weaknesses", Summary: "ok", Effectiveness: "undetermined", NextAction: "none"}, Coverage: Coverage{Execution: "completed", Routes: DimensionCoverage{Explanation: "none"}, Workflows: DimensionCoverage{Observed: 0, Total: &zero, Percent: &zero, TotalKnown: true, Explanation: "none"}, Detector: DimensionCoverage{Explanation: "none"}}, Observations: []Observation{}, Workflows: []WorkflowResult{}, Issues: []Issue{}, Controls: []Control{}, Inconclusive: []Inconclusive{}, ToolingFailures: []ToolingFailure{}, Evidence: []EvidenceRecord{}, Actions: ActionQueues{ProductRemediation: []Action{}, AssessmentGaps: []Action{}, ToolingDefects: []Action{}}, Interpretation: Interpretation{State: "disabled", Suggestions: []Suggestion{}}, Limitations: []string{}, IntegrityErrors: []string{}}
}
