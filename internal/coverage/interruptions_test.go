package coverage

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPermittedVisitsSeparateEvidenceAndIdentity(t *testing.T) {
	report := Report{Results: []Result{
		{Purpose: "monitor", Identity: "verified", Expect: "served", ObservedIdentity: "verified", Outcome: "challenged"},
		{Purpose: "monitor", Identity: "verified", Expect: "served", ObservedIdentity: "verified", Outcome: "unknown", DetectorAction: "monitor"},
		{Purpose: "monitor", Identity: "verified", Expect: "served", ObservedIdentity: "declared", Outcome: "blocked", DetectorAction: "block"},
		{Purpose: "monitor", Identity: "verified", Expect: "served", ObservedIdentity: "verified", Outcome: "served", DetectorAction: "allow"},
		{Purpose: "monitor", Identity: "verified", Expect: "served", ObservedIdentity: "verified", Outcome: "served"},
		{Purpose: "monitor", Identity: "declared", Expect: "served", ObservedIdentity: "declared", Outcome: "served", DetectorAction: "throttle"},
		{Purpose: "monitor", Identity: "verified", Expect: "blocked", ObservedIdentity: "verified", Outcome: "blocked", DetectorAction: "block"},
		{Purpose: "qa-browser", Identity: "declared", Expect: "served"},
	}}
	out := report.PermittedVisits()
	if len(out.Groups) != 3 {
		t.Fatal(out)
	}
	v, d, q := out.Groups[0], out.Groups[1], out.Groups[2]
	if v.Planned != 5 || v.Unavailable != 2 || v.InterruptionRate.Denominator != 3 || v.InterruptionRate.Numerator != 1 || v.Challenged != 1 || v.Blocked != 0 || v.FlagRate.Denominator != 2 || v.FlagRate.Numerator != 1 || v.FlagRate.Interval != nil || v.InterruptionRate.Value == nil {
		t.Fatalf("verified monitor: %+v", v)
	}
	if d.Identity != "declared" || d.FlaggedAndServed != 1 || d.InterruptionRate.Numerator != 0 || d.Planned != 1 {
		t.Fatalf("declared monitor: %+v", d)
	}
	if q.Purpose != "qa-browser" || q.Measured != 0 || q.Unavailable != 1 || q.FlagRate.Value != nil || q.InterruptionRate.Reason == "" {
		t.Fatalf("QA: %+v", q)
	}
}

func TestPermittedVisitsDoNotCountOtherPolicyFailuresAsInterruptions(t *testing.T) {
	p := plan(`{"id":"preview","purpose":"link-preview","identity":"declared","expect":"served"}`)
	e := observed(`{"id":"preview","purpose":"link-preview","identity":"declared","outcome":"served","invitation":{"consumed":true,"session_created":false,"user_confirmed":false}}`)
	r, err := run(t, p, e)
	if err != nil || r.Total.Fail != 1 {
		t.Fatal(err, r)
	}
	g := r.PermittedVisits().Groups[0]
	if g.Measured != 1 || g.Served != 1 || g.InterruptionRate.Numerator != 0 || g.FlagRate.Denominator != 0 {
		t.Fatal(g)
	}
}

func TestPermittedVisitsNoPermittedCases(t *testing.T) {
	r, err := run(t, plan(strings.Replace(monitor, "served", "blocked", 1)), observed(ping))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(r.PermittedVisits())
	if err != nil || !strings.Contains(string(data), `"groups":[]`) {
		t.Fatalf("%v: %s", err, data)
	}
}
