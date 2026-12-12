package assessment

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestConfirmationNeedsMatchingIndependentEvidence(t *testing.T) {
	w := workflow("order", "policy", "prevented", []string{"business_outcome"}, nil)
	a := Observation{ID: "one", WorkflowID: w.ID, PolicyID: w.PolicyID, IndependentGroup: "a", EvidenceRefs: []string{"file-a"}, Execution: "completed", Observed: "response", BusinessOutcome: "completed", DetectorEvidence: "unavailable", Confirmation: "confirmed_weakness"}
	b := a
	b.ID, b.IndependentGroup, b.EvidenceRefs = "two", "b", []string{"file-b"}
	for _, tc := range []struct {
		name   string
		change func(*Observation)
	}{
		{"failed execution", func(o *Observation) { o.Execution = "failed" }},
		{"shared file", func(o *Observation) { o.EvidenceRefs = a.EvidenceRefs }},
		{"wrong policy", func(o *Observation) { o.PolicyID = "other" }},
		{"issuance alone", func(o *Observation) { o.ChallengeTokenIssued = true }},
		{"same trial", func(o *Observation) { o.IndependentGroup = a.IndependentGroup }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := b
			tc.change(&other)
			r := buildFixture(t, []Observation{a, other}, []Workflow{w}, []string{"duplicate"}, func(f *ObservationFile) {
				f.Source.Integrity = "verified_signature"
				f.Evidence[0].Integrity = "verified_signature"
				f.Costs = Costs{MeasurementRequests: 2, ModelCalls: 1}
			})
			if len(r.Issues) != 0 || len(r.Inconclusive) == 0 || r.Costs.MeasurementRequests != 2 || r.Costs.ModelCalls != 0 || r.SourceModelCosts.ModelCalls != 1 {
				t.Fatal("unsubstantiated issue or double-counted costs")
			}
			for _, o := range r.Observations {
				if o.Confirmation == "confirmed_weakness" {
					t.Fatal("imported confirmation trusted")
				}
			}
			for _, i := range r.Inputs {
				if i.Integrity == "verified_signature" {
					t.Fatal("unverified signature promoted")
				}
			}
			for _, e := range r.Evidence {
				if e.Integrity == "verified_signature" {
					t.Fatal("unverified evidence promoted")
				}
			}
		})
	}
	if x, _ := independentPair([]*Observation{&a, &b}, map[string]string{"file-a": "digest", "file-b": "digest"}); x != nil {
		t.Fatal("identical contents used twice")
	}
	for _, requirement := range []string{"detector_action", "controlled_comparison", "challenge_issuance"} {
		w.EvidenceRequirements = []string{"business_outcome", requirement}
		r := buildFixture(t, []Observation{a, b}, []Workflow{w}, nil, nil)
		if r.Coverage.Workflows.Observed != 0 || len(r.Issues) != 0 {
			t.Errorf("ignored requirement %s", requirement)
		}
	}
}

func TestConflictingObservationImportsWithholdBoth(t *testing.T) {
	root := t.TempDir()
	target := TargetProvenance{Revision: "r1", Environment: "local", SessionState: "synthetic", ObservationWindow: "window"}
	o := Observation{ID: "attempt", WorkflowID: "order", Execution: "completed", Observed: "response", BusinessOutcome: "completed", DetectorEvidence: "unavailable", EvidenceRefs: []string{"ref"}}
	first := writeFixtureAt(t, root, "one.json", []Observation{o}, target, nil)
	o.BusinessOutcome = "prevented"
	second := writeFixtureAt(t, root, "two.json", []Observation{o}, target, nil)
	r, err := Build(BuildOptions{InputRoot: root, ToolVersion: "test", InvestigationPath: first, EvidencePaths: []string{second}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Observations) != 0 || len(r.Inconclusive) != 1 {
		t.Fatal("conflict selected a winner")
	}
}

func TestComparablePolicyAndRevision(t *testing.T) {
	root := t.TempDir()
	w := workflow("order", "policy", "prevented", []string{"business_outcome"}, nil)
	target := TargetProvenance{Revision: "r1", Environment: "local", SessionState: "synthetic", ObservationWindow: "window"}
	o := Observation{ID: "trial", WorkflowID: "order", PolicyID: "policy", Execution: "completed", Observed: "response", BusinessOutcome: "prevented", DetectorEvidence: "unavailable", EvidenceRefs: []string{"fact"}}
	opts := BuildOptions{InputRoot: root, ToolVersion: "test"}
	build := func() Report {
		opts.InvestigationPath = writeFixtureAt(t, root, "trial.json", []Observation{o}, target, nil)
		opts.WorkflowPath = writeWorkflowFile(t, root, []Workflow{w}, target)
		r, err := Build(opts)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	baseline := build()
	opts.BaselinePath = filepath.Join(root, "base.json")
	writeJSON(t, opts.BaselinePath, baseline)
	opts.BaselineSHA256 = digestFile(t, opts.BaselinePath)
	target.Revision = "r2"
	if build().Comparison.Incomparable != 1 {
		t.Fatal("unapproved change compared")
	}
	opts.AllowRevisionChange = true
	r := build()
	if r.Comparison.Passing != 1 || r.Comparison.RevisionChange != "r1 to r2" {
		t.Fatal("approved revision mismatch")
	}
	path, _, err := WriteBundle(t.TempDir(), r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "assessment.v1.schema.json"), path); err != nil {
		t.Fatal(err)
	}
	o.Execution = "failed"
	if build().Comparison.CoverageLost != 1 {
		t.Fatal("lost control ignored")
	}
	o.Execution = "completed"
	w.Policy = "A different policy under the same ID."
	if build().Comparison.Incomparable != 1 {
		t.Fatal("changed policy counted as passing")
	}
}

func TestBundleRejectsExistingEvidenceDirectoryLink(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "evidence")); err != nil {
		t.Skip(err)
	}
	if _, _, err := WriteBundle(root, minimalReport()); err == nil {
		t.Fatal("existing link accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "assessment.json")); !os.IsNotExist(err) {
		t.Fatal("partial bundle written")
	}
}

func TestLegacyTransportExpectationIsNotBusinessOutcome(t *testing.T) {
	a := investigation.Artifact{InvestigationID: "local", Observations: []investigation.Observation{{ID: "attempt", Status: 401, Evaluation: "matched", ExpectedBehavior: investigation.ExpectedBehavior{Outcome: "denied"}}}}
	obs := importInvestigation(a, loaded{}).observations[0]
	if obs.BusinessOutcome != "unknown" || obs.Expectation.Outcome != "unknown" || obs.Expectation.Source != "unknown" {
		t.Fatal("legacy status interpreted as workflow evidence")
	}
}

func TestAllDomainReportsMatchSchema(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "domains")
	for _, item := range []struct{ name, domain string }{{"commerce", "commerce"}, {"commerce-regression", "commerce"}, {"scheduling", "scheduling"}} {
		r, err := Build(BuildOptions{InputRoot: root, InvestigationPath: filepath.Join(root, item.name+"-observations.json"), WorkflowPath: filepath.Join(root, item.domain+"-workflows.yaml"), ToolVersion: "test"})
		if err != nil {
			t.Fatal(err)
		}
		path, _, err := WriteBundle(t.TempDir(), r)
		if err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "assessment.v1.schema.json"), path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDiscoveryCountsOnlyObservedRoutes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "discovery.json")
	doc := discovery.Document{Schema: discovery.Schema, TargetOrigin: "https://fixture.example.test", Routes: []discovery.Route{{Path: "/"}, {Path: "/supplied"}}, Coverage: discovery.Coverage{ObservedRoutes: 1, SuppliedRoutes: 1}}
	build := func() Report {
		writeJSON(t, path, doc)
		r, err := Build(BuildOptions{InputRoot: dir, DiscoveryPath: path, ToolVersion: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	healthy := build()
	if healthy.Coverage.Execution != "completed" || healthy.Coverage.Routes.Observed != 1 || healthy.Coverage.Workflows.TotalKnown {
		t.Fatal("wrong discovery-only coverage")
	}
	doc.Routes = nil
	doc.Coverage = discovery.Coverage{}
	doc.Failures = []string{"tunnel connection failed"}
	failed := build()
	if failed.Coverage.Execution != "failed" || failed.Coverage.Routes.Observed != 0 || failed.Headline.State != "execution_failed" {
		t.Fatal("failed discovery looked healthy")
	}
	r := buildFixture(t, []Observation{{ID: "one", Observed: "response", Execution: "completed", BusinessOutcome: "unknown", DetectorEvidence: "unavailable"}}, nil, nil, nil)
	if r.Coverage.Routes.Observed != 0 {
		t.Fatal("response counted as discovered route")
	}
}
