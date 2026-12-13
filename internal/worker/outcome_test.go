package worker

import (
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func TestBusinessOutcomeCompletionIsIndependentFromLaterDetectorBlock(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "login", Action: "submit-login", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{401, 403, 429}}}}
	now := time.Now().UTC()
	outcome := evaluateBusinessOutcome(scenario, []model.HTTPObservation{
		{ScenarioAction: "submit-login", Method: "POST", ResponseStatus: 200, FinishedAt: now, Provenance: model.Provenance{Observer: model.PlaneWorker}},
		{ScenarioAction: "submit-login", Method: "POST", ResponseStatus: 403, FinishedAt: now.Add(time.Millisecond), Provenance: model.Provenance{Observer: model.PlaneWorker}},
	})
	if outcome.Effect != "completed" || len(outcome.Assertions) != 1 || outcome.Assertions[0].Completed != 1 || outcome.Assertions[0].Prevented != 1 {
		t.Fatalf("outcome=%+v", outcome)
	}
	if outcome.Provenance.Observer != model.PlaneWorker || outcome.Provenance.Implementation == "" {
		t.Fatalf("provenance=%+v", outcome.Provenance)
	}
}

func TestBusinessOutcomeUnresolvedChallengeIsNotCompleted(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "challenge-replay", Action: "solve-synthetic-challenge", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{403}}}}
	outcome := evaluateBusinessOutcome(scenario, []model.HTTPObservation{{ScenarioAction: "solve-synthetic-challenge", Method: "POST", ResponseStatus: 401, FinishedAt: time.Now().UTC()}})
	if outcome.Effect != "unobserved" || outcome.Assertions[0].Unobserved != 1 || outcome.Reason == "" {
		t.Fatalf("outcome=%+v", outcome)
	}
}

func TestBusinessOutcomeUnknownWhenScenarioHasNoAssertion(t *testing.T) {
	outcome := evaluateBusinessOutcome(model.Scenario{}, []model.HTTPObservation{{ScenarioAction: "unknown", ResponseStatus: 200}})
	if outcome.Effect != "unobserved" || outcome.Reason == "" || len(outcome.Assertions) != 0 {
		t.Fatalf("outcome=%+v", outcome)
	}
}

func TestBusinessOutcomeRequiresAllEvidenceKnownBeforePrevented(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "scrape", Action: "fetch-catalog", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{403, 429}}}}
	outcome := evaluateBusinessOutcome(scenario, []model.HTTPObservation{
		{ScenarioAction: "fetch-catalog", ResponseStatus: 403},
		{ScenarioAction: "fetch-catalog", ResponseStatus: 0, Error: "connection closed"},
	})
	if outcome.Effect != "unobserved" || outcome.Assertions[0].Prevented != 1 || outcome.Assertions[0].Unobserved != 1 {
		t.Fatalf("outcome=%+v", outcome)
	}
}

func TestFCaptchaBusinessOutcomeUsesTokenDecisionInsteadOfHTTP200(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "test", Action: "investigation:verify", PreventedStatuses: []int{200}}}}
	for _, test := range []struct{ body, want string }{{`{"schema":"fcaptcha-decision.v1","success":true,"token_issued":true}`, "completed"}, {`{"schema":"fcaptcha-decision.v1","success":false,"token_issued":false}`, "prevented"}, {`{}`, "unobserved"}} {
		o := model.HTTPObservation{ScenarioAction: "investigation:verify", ResponseStatus: 200, ResponseBody: &model.CapturedBody{Text: test.body}, Provenance: model.Provenance{Implementation: "Chromium FCaptcha response capture"}}
		got := evaluateBusinessOutcome(scenario, []model.HTTPObservation{o})
		if got.Effect != test.want {
			t.Fatalf("%s: %+v", test.body, got)
		}
	}
}

func TestTypedChallengeOutcomeDoesNotClaimDownstreamAcceptance(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "issuance", Action: "issue-challenge"}}}
	observation := model.HTTPObservation{ScenarioAction: "issue-challenge", ResponseStatus: 200, NormalizedOutcome: &model.NormalizedOutcomeEvidence{Objective: "challenge_issuance", Effect: "completed", TokenPresence: true, DownstreamConfirmed: false, Reason: "issuance only"}}
	outcome := evaluateBusinessOutcome(scenario, []model.HTTPObservation{observation})
	if outcome.Effect != "completed" || observation.NormalizedOutcome.DownstreamConfirmed {
		t.Fatalf("typed issuance evidence was lost or promoted: %+v", outcome)
	}
}

func TestEgressRefusalIsNeverAttributedToTheTarget(t *testing.T) {
	scenario := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "read", Action: "benign-browse", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{401, 403, 429}}}}
	refused := model.HTTPObservation{ScenarioAction: "benign-browse", Method: "GET", ResponseStatus: 403, ResponseHeaders: model.NewHeaders(map[string][]string{"X-Botrange-Egress-Denial": {"budget"}})}
	observations := []model.HTTPObservation{refused, refused, refused}
	outcome := evaluateBusinessOutcome(scenario, observations)
	if outcome.Effect != "unobserved" || outcome.Assertions[0].Prevented != 0 || outcome.Assertions[0].Unobserved != 3 {
		t.Fatalf("egress refusals were counted as a target outcome: %+v", outcome)
	}
	limitation := harnessLimitation(scenario, observations)
	if !strings.Contains(limitation, "refused 3 of 3") || !strings.Contains(limitation, "budget") {
		t.Fatalf("limitation=%q", limitation)
	}
	blocked := model.HTTPObservation{ScenarioAction: "benign-browse", Method: "GET", ResponseStatus: 403}
	if got := harnessLimitation(scenario, []model.HTTPObservation{blocked}); got != "" {
		t.Fatalf("a target 403 was treated as a harness limitation: %q", got)
	}
}

func TestMissingScenarioRoutesAreUnavailableNotPrevented(t *testing.T) {
	read := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "read", Action: "fetch-catalog", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{401, 403, 429}}}}
	missing := model.HTTPObservation{ScenarioAction: "fetch-catalog", Method: "GET", ResponseStatus: 404}
	served := model.HTTPObservation{ScenarioAction: "fetch-catalog", Method: "GET", ResponseStatus: 200}
	if outcome := evaluateBusinessOutcome(read, []model.HTTPObservation{missing, missing}); outcome.Effect != "unobserved" || outcome.Assertions[0].Prevented != 0 {
		t.Fatalf("a missing route was counted as prevented: %+v", outcome)
	}
	if got := harnessLimitation(read, []model.HTTPObservation{missing, missing}); !strings.Contains(got, "404 for all 2") || !strings.Contains(got, "--discovery-map") {
		t.Fatalf("limitation=%q", got)
	}
	if got := harnessLimitation(read, []model.HTTPObservation{missing, served}); got != "" {
		t.Fatalf("a partly served scenario was treated as unavailable: %q", got)
	}
	// Fixed probes ask for paths that should not exist, so 404 stays a result.
	probe := model.Scenario{OutcomeAssertions: []model.OutcomeAssertion{{ID: "probe", Action: "probe-public-path", CompletedStatuses: []int{200}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{401, 403, 404, 429}}}}
	absent := model.HTTPObservation{ScenarioAction: "probe-public-path", Method: "GET", ResponseStatus: 404}
	if got := harnessLimitation(probe, []model.HTTPObservation{absent, absent}); got != "" {
		t.Fatalf("probe 404s were treated as a harness limitation: %q", got)
	}
}

func TestJoinTargetPathKeepsTrailingSlashWithoutDoublingRoot(t *testing.T) {
	for _, tc := range []struct{ base, request, want string }{
		{"", "/", "/"},
		{"/", "/", "/"},
		{"", "/product/edge-sensor/", "/product/edge-sensor/"},
		{"", "/catalog", "/catalog"},
		{"/app", "/catalog/", "/app/catalog/"},
		{"/app/", "/", "/app/"},
	} {
		if got := joinTargetPath(tc.base, tc.request); got != tc.want {
			t.Errorf("joinTargetPath(%q, %q) = %q, want %q", tc.base, tc.request, got, tc.want)
		}
	}
}
