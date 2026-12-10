package exporter

import (
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

func fixtureReport() scoring.Report {
	return scoring.Report{RunID: "run", GeneratedAt: time.Unix(0, 0).UTC(), Findings: []scoring.Finding{{Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CellID: "cell", ScenarioID: "oat-008-credential-stuffing", RouteSelector: "login-form", OAT: []string{"OAT-008"}, Severity: "high", Summary: "detector miss", Verdict: model.Verdict{State: "observed"}, Evidence: []model.EvidenceSummary{{Kind: "finding-shareable", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}}
}

func TestSARIFCarriesStableFingerprintAndRemediation(t *testing.T) {
	value := BuildSARIF(fixtureReport(), "0.5.0")
	if value.Version != "2.1.0" || len(value.Runs) != 1 || len(value.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF: %+v", value)
	}
	result := value.Runs[0].Results[0]
	if result.PartialFingerprints["botrange/v1"] == "" || result.Properties.Remediation == "" || len(result.Properties.Evidence) != 1 {
		t.Fatalf("SARIF lost finding context: %+v", result)
	}
}

func TestZAPCarriesHonestAlertContext(t *testing.T) {
	value := BuildZAP(fixtureReport())
	alert := value.Site[0].Alerts[0]
	if alert.RiskCode != "3" || alert.Instances[0].URI != "botrange://route-selector/login-form" || alert.CWEID != "0" {
		t.Fatalf("unexpected ZAP alert: %+v", alert)
	}
}
