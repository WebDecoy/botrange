package investigation

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestOwnedInvestigationProfileIsStrictAndPinned(t *testing.T) {
	profile, data, err := ReadProfile(filepath.Join("..", "..", "testdata", "investigation-profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if profile.Target.Revision != "reference.v11" || profile.Target.Origin != "http://127.0.0.1:8787" || len(profile.Routes) != 3 || len(data) == 0 || profile.SourceSHA256 == "" {
		t.Fatalf("unexpected owned investigation profile: %+v", profile)
	}
	for _, route := range profile.Routes {
		if strings.Contains(route.Purpose, "seeded") || strings.Contains(route.Purpose, "defect") {
			t.Fatalf("hidden seeded behavior leaked into the agent-facing profile: %+v", route)
		}
	}
}

func fixtureProfile() Profile {
	return Profile{
		Schema: ProfileSchema, ID: "account-isolation", Objective: "Verify synthetic account isolation without expanding authority.",
		Target:            Target{Origin: "http://127.0.0.1:8787", Revision: "reference.investigation.v1", Source: "owned local fixture contract"},
		SyntheticAccounts: []SyntheticAccount{{Alias: "primary", Description: "purpose-built primary account"}, {Alias: "secondary", Description: "purpose-built secondary account"}},
		Routes: []Route{
			{ID: "account-summary", Method: "GET", Path: "/investigation/accounts/{account}/summary", Effect: "read", Purpose: "Observe the selected synthetic account summary.", Source: "owned fixture route", BoundedImpact: "Synthetic summary visibility only.", Severity: "informational", Remediation: "Retain account-scoped authorization.", RetestGuidance: "Repeat the same synthetic summary request.", Accounts: []string{"primary", "secondary"}, Variants: []Variant{{ID: "default"}}, ExpectedBehavior: ExpectedBehavior{Outcome: "allowed", Statuses: []int{200}, JSONField: "business_state", Equals: "visible"}},
			{ID: "account-export", Method: "GET", Path: "/investigation/accounts/{account}/export", Effect: "read", Purpose: "Test account-scoped export authorization.", Source: "owned fixture route", BoundedImpact: "Synthetic secondary account export data exposure.", Severity: "medium", Remediation: "Bind the export subject to the authenticated synthetic account and reject mismatches.", RetestGuidance: "Repeat the cross-account action and require business_state=denied.", Accounts: []string{"primary", "secondary"}, Variants: []Variant{{ID: "own"}, {ID: "cross", Query: map[string]string{"subject": "secondary"}}}, ExpectedBehavior: ExpectedBehavior{Outcome: "denied", Statuses: []int{403}, JSONField: "business_state", Equals: "denied"}},
		},
		InitialScript: []ActionSelection{{ActionID: "account-summary", AccountAlias: "primary", VariantID: "default"}},
		Lifecycle:     Lifecycle{Mode: "read_only"},
		Budget:        InvestigationBudget{Traffic: model.Budget{Requests: 12, Bytes: 1 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30}, MaxTurns: 6, MaxFollowups: 3},
	}
}

func TestProfileAndPolicyResolveOnlyPinnedActions(t *testing.T) {
	profile := fixtureProfile()
	if err := ValidateProfile(profile); err != nil {
		t.Fatal(err)
	}
	policy, err := NewPolicy(profile)
	if err != nil {
		t.Fatal(err)
	}
	proposal := Proposal{ActionID: "account-summary", AccountAlias: "primary", VariantID: "default", Hypothesis: "The primary summary is accessible.", Expected: "The business state is visible.", Explanation: "This establishes the authorized baseline."}
	decision, err := policy.Validate(proposal)
	if err != nil || !decision.Allowed || decision.Resolved.Path != "/investigation/accounts/primary/summary" {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	for name, mutate := range map[string]func(*Proposal){
		"forbidden route": func(value *Proposal) { value.ActionID = "shell" },
		"unknown alias":   func(value *Proposal) { value.AccountAlias = "customer" },
		"unknown variant": func(value *Proposal) { value.VariantID = "arbitrary-url" },
		"secret request":  func(value *Proposal) { value.Hypothesis = "" },
	} {
		t.Run(name, func(t *testing.T) {
			probe := proposal
			mutate(&probe)
			if result, err := policy.Validate(probe); err == nil || result.Allowed {
				t.Fatalf("unsafe proposal accepted: %+v", result)
			}
		})
	}
}

func TestPolicyDeduplicatesAndCannotEscalateBudgets(t *testing.T) {
	profile := fixtureProfile()
	policy, _ := NewPolicy(profile)
	proposal := Proposal{ActionID: "account-export", AccountAlias: "primary", VariantID: "cross", Hypothesis: "The export may not enforce subject ownership.", Expected: "The business state remains denied.", Explanation: "The summary response suggested an account export capability."}
	first, err := policy.Validate(proposal)
	if err != nil || !first.Allowed || first.FollowupNumber != 1 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := policy.Validate(proposal)
	if err == nil || !second.Deduplicated || second.Allowed {
		t.Fatalf("duplicate accepted: %+v err=%v", second, err)
	}
	turns, followups, mutations := policy.Remaining()
	if turns != profile.Budget.MaxTurns-2 || followups != profile.Budget.MaxFollowups-1 || mutations != 0 {
		t.Fatalf("unexpected remaining budgets: %d %d %d", turns, followups, mutations)
	}
}

func TestPolicyInitialActionDoesNotConsumeProviderTurnOrFollowup(t *testing.T) {
	profile := fixtureProfile()
	policy, _ := NewPolicy(profile)
	selection := profile.InitialScript[0]
	proposal := Proposal{ActionID: selection.ActionID, AccountAlias: selection.AccountAlias, VariantID: selection.VariantID, Hypothesis: "Establish the pinned initial observation.", Expected: "Observe the declared business state.", Explanation: "Execute the profile-authored initial script."}
	decision, err := policy.ValidateInitial(proposal)
	if err != nil || !decision.Allowed {
		t.Fatalf("initial action was not accepted: %+v err=%v", decision, err)
	}
	turns, followups, _ := policy.Remaining()
	if turns != profile.Budget.MaxTurns || followups != profile.Budget.MaxFollowups {
		t.Fatalf("initial action consumed provider authority: turns=%d followups=%d", turns, followups)
	}
	proposal.ActionID = "account-export"
	proposal.VariantID = "cross"
	if decision, err := policy.ValidateInitial(proposal); err == nil || decision.Allowed {
		t.Fatalf("non-initial action crossed initial policy path: %+v err=%v", decision, err)
	}
}

func TestPolicyReproductionMustMatchPreviouslyAllowedExactAction(t *testing.T) {
	profile := fixtureProfile()
	policy, _ := NewPolicy(profile)
	selection := ActionSelection{ActionID: "account-export", AccountAlias: "primary", VariantID: "cross"}
	if decision, err := policy.ValidateReproduction(selection); err == nil || decision.Allowed {
		t.Fatalf("unseen action accepted for reproduction: %+v err=%v", decision, err)
	}
	proposal := Proposal{ActionID: selection.ActionID, AccountAlias: selection.AccountAlias, VariantID: selection.VariantID, Hypothesis: "The export may not enforce subject ownership.", Expected: "The business state remains denied.", Explanation: "The summary advertised an export capability."}
	if _, err := policy.Validate(proposal); err != nil {
		t.Fatal(err)
	}
	decision, err := policy.ValidateReproduction(selection)
	if err != nil || !decision.Allowed || decision.Resolved.Selection != selection {
		t.Fatalf("exact allowed action could not be reproduced: %+v err=%v", decision, err)
	}
	selection.VariantID = "own"
	if decision, err := policy.ValidateReproduction(selection); err == nil || decision.Allowed {
		t.Fatalf("changed reproduction accepted: %+v err=%v", decision, err)
	}
}

func TestProfileRejectsAuthorityExpansionAndSecretBearingInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Profile)
		want   string
	}{
		{"external path", func(p *Profile) { p.Routes[0].Path = "https://example.invalid/escape" }, "path"},
		{"non-http origin", func(p *Profile) { p.Target.Origin = "ftp://127.0.0.1:8787" }, "HTTP or HTTPS"},
		{"traversal", func(p *Profile) { p.Routes[0].Path = "/investigation/../escape" }, "path"},
		{"secret variant", func(p *Profile) { p.Routes[0].Variants[0].Query = map[string]string{"token": "literal"} }, "variant"},
		{"mutation in readonly", func(p *Profile) { p.Routes[0].Effect, p.Routes[0].Method = "mutation", "POST" }, "read_only"},
		{"automatic resume", func(p *Profile) { p.Lifecycle.ResumeMutation = true }, "resume"},
		{"budget escalation", func(p *Profile) { p.Budget.Traffic.Requests = 101 }, "budget"},
		{"duplicate initial action", func(p *Profile) { p.InitialScript = append(p.InitialScript, p.InitialScript[0]) }, "duplicate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := fixtureProfile()
			test.mutate(&profile)
			if err := ValidateProfile(profile); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
		})
	}
}
