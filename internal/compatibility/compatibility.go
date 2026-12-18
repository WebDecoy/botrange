package compatibility

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const Schema = "compatibility.v1"

type Contract struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`
	Readable           []string `json:"readable"`
	Writable           []string `json:"writable"`
	ExactForComparison bool     `json:"exact_for_comparison"`
	Policy             string   `json:"policy"`
}

type Document struct {
	Schema               string     `json:"schema"`
	ReleaseStatus        string     `json:"release_status"`
	ActiveWindow         string     `json:"active_window"`
	ProposedStableWindow string     `json:"proposed_stable_window"`
	Contracts            []Contract `json:"contracts"`
	Limitations          []string   `json:"limitations"`
}

func Current() Document {
	schema := func(name, version, policy string) Contract {
		return Contract{Name: name, Kind: "schema", Readable: []string{version}, Writable: []string{version}, Policy: policy}
	}
	return Document{
		Schema:               Schema,
		ReleaseStatus:        "pre-1.0",
		ActiveWindow:         "Only the exact versions listed below are supported before 1.0. No implicit downgrade, upgrade, or scoring conversion is performed.",
		ProposedStableWindow: "Subject to maintainer approval, a stable schema or adapter-protocol major version remains readable for at least 12 months after its successor is released. Writers emit only the current version.",
		Contracts: []Contract{
			schema("agent-directory-resolution", "agent-directory-resolution.v1", "draft and key-resolution provenance remain explicit"),
			schema("auth-replay", "auth-replay.v1", "authentication failures and skipped interactive steps are preserved"),
			schema("cleanup-conformance", "cleanup-conformance.v1", "successful artifacts require a real scoped OCI failure and complete fallback cleanup"),
			schema("compatibility", "compatibility.v1", "the matrix describes implemented support and proposed policy separately"),
			schema("config", "config.v1", "unknown fields and versions fail closed"),
			schema("coverage-policy", "coverage-policy.v1", "a policy defines expected outcomes and a suite revision"),
			schema("coverage-observations", "coverage-observations.v1", "observations must match the policy suite and case identities are evaluated separately"),
			schema("coverage-report", "coverage-report.v1", "ordinary coverage output retains the original status and reason codes"),
			schema("coverage-review", "coverage-review.v1", "a review records verdicts, input digests and permitted visit counts"),
			schema("coverage-interruptions", "coverage-interruptions.v1", "service outcomes and detector flags use separate denominators"),
			{Name: "coverage-snapshot", Kind: "schema", Readable: []string{"coverage-snapshot.v1"}, Writable: []string{"coverage-snapshot.v1"}, ExactForComparison: true, Policy: "history compares snapshots only within the same suite, source and policy digest"},
			schema("coverage-history", "coverage-history.v1", "a history summary cannot replace a timestamped snapshot"),
			schema("detector", "detector.v1", "capabilities and evidence planes must be declared explicitly"),
			schema("discovery", "discovery.v1", "discovery remains non-scoring and retains route provenance"),
			schema("egress-performance", "egress-performance.v1", "results identify the bounded local fixture and keep capture and adapter costs separate"),
			schema("encrypted-evidence", "encrypted-evidence.v1", "authentication and key-derivation metadata are required"),
			schema("finding", "finding.v1", "replay verifies the stored manifest and evidence hash"),
			schema("human-baseline-report", "human-baseline-report.v1", "human and automated baselines remain statistically separate"),
			schema("human-corpus", "human-corpus.v1", "consent-review metadata is mandatory and is never synthesized"),
			schema("investigation-profile", "investigation-profile.v1", "typed routes, aliases, lifecycle, revision, expected behavior and budgets fail closed"),
			schema("investigation", "investigation.v1", "claims require exact ordinary evidence references and confirmed weaknesses require a distinct trusted reproduction"),
			schema("investigation-evaluation", "investigation-evaluation.v1", "five paired trials retain common authority, alternating order, independent seeds, arm metrics and measured timing"),
			schema("leaderboard-submission", "leaderboard-submission.v1", "aggregate-only submissions bind signed source artifacts while all publication gates remain pending"),
			schema("leaderboard-verification", "leaderboard-verification.v1", "technical verification never grants publication readiness or authenticates human approvals"),
			{Name: "manifest", Kind: "schema", Readable: []string{"manifest.v1"}, Writable: []string{"manifest.v1"}, ExactForComparison: true, Policy: "reconstruction and replay require exact scenario, detector, and image pins"},
			schema("model-action-transcript", "model-action-transcript.v1", "interactive action feedback is privacy-bounded and controller parameters are retained only by digest"),
			schema("model-provider-session", "model-provider-session.v1", "host inference provenance retains bounded usage and response identifier digests without prompts, tool arguments, or credentials"),
			schema("owasp-mapping-registry", "owasp-mapping-registry.v1", "source versions and hashes are pinned and independent review status remains explicit"),
			schema("ownership-proof", "ownership-proof.v1", "proofs bind exact scope and expire within 30 days"),
			schema("regression-gate", "regression-gate.v1", "controlled axes and unavailable metrics remain explicit"),
			schema("report", "report.v1", "derived reports retain the source scoring version"),
			schema("run-event", "run-event.v1", "privacy-bounded JSONL events omit URLs, payloads, signals, secrets and evidence content"),
			schema("run-index", "run-index.v1", "the local SQLite projection binds entries to hashed file artifacts and preserves failure coverage"),
			schema("sarif-export", "sarif-2.1.0", "the local export profile is a strict subset of SARIF 2.1.0"),
			schema("scenario", "scenario.v1", "scenario content versions are pinned separately in manifests"),
			schema("trace-parquet", "botrange.trace.parquet.v1", "cell rows preserve planned denominators and explicit failure states without request or response content"),
			schema("traffic-adapter-declaration", "traffic-adapter.v1", "human-operated and fixture-only claims remain explicit and mutually exclusive"),
			schema("verdict", "verdict.v1", "failure states are not converted"),
			schema("visit-comparison", "visit-comparison.v1", "one saved evaluation with separate scripted and model-directed outcomes"),
			schema("visit-audit", "visit-audit.v1", "two saved evaluations with explicit comparison denominators"),
			schema("visitor-replay", "visitor-replay.v1", "replay results distinguish missing cases from changed outcomes"),
			schema("zap-export", "zap-alerts.v1", "the local ZAP alert export profile is versioned independently"),
			{Name: "detector-adapter", Kind: "protocol", Readable: []string{"botrange.adapter.v1"}, Writable: []string{"botrange.adapter.v1"}, Policy: "OCI images and declarations are pinned exactly per run"},
			{Name: "traffic-adapter", Kind: "protocol", Readable: []string{"botrange.trafficadapter.v1"}, Writable: []string{"botrange.trafficadapter.v1"}, Policy: "challenge tokens remain memory-only and OCI images and declarations are pinned exactly per run"},
			{Name: "scoring", Kind: "method", Readable: []string{"0.1.0-alpha.3"}, Writable: []string{"0.1.0-alpha.3"}, ExactForComparison: true, Policy: "results from different scoring versions are incompatible, never converted"},
		},
		Limitations: []string{
			"This pre-1.0 matrix is an implemented compatibility boundary, not a stable-release promise.",
			"The proposed stable window requires named-maintainer approval and an end-of-life announcement process before release.",
			"Support for a document version does not establish that two results are comparable.",
			"Read includes schema validation. A report is not necessarily accepted as command input.",
			"Check SUPPORT.md for stable commands and preview features.",
		},
	}
}

func Check(name, version, mode string) error {
	if mode != "read" && mode != "write" {
		return errors.New("compatibility mode must be read or write")
	}
	for _, contract := range Current().Contracts {
		if contract.Name != name {
			continue
		}
		versions := contract.Readable
		if mode == "write" {
			versions = contract.Writable
		}
		if !slices.Contains(versions, version) {
			return fmt.Errorf("version is outside the active pre-1.0 compatibility window for %s (%s supports %s)", name, mode, strings.Join(versions, ", "))
		}
		return nil
	}
	return errors.New("unknown compatibility contract. Run botrange compatibility show to list supported names")
}
