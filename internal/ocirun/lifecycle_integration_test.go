package ocirun

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func TestOCIReadOnlyR0R2AndR3RunAgainstOwnedTargetWithoutReferenceEndpoints(t *testing.T) {
	if os.Getenv("BOTRANGE_OCI_INTEGRATION") != "1" {
		t.Skip("set BOTRANGE_OCI_INTEGRATION=1 to run the local Docker fixture")
	}
	image := os.Getenv("BOTRANGE_TEST_IMAGE")
	if image == "" {
		image = "botrange:dev"
	}
	if err := command("docker", "image", "inspect", image); err != nil {
		t.Fatal(err)
	}
	suffix := strings.ToLower(time.Now().UTC().Format("150405"))
	targetNetwork := "botrange-target-lifecycle-" + suffix
	targetContainer := "botrange-owned-target-" + suffix
	_ = command("docker", "rm", "-f", targetContainer)
	_ = command("docker", "network", "rm", targetNetwork)
	if err := command("docker", "network", "create", targetNetwork); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command("docker", "rm", "-f", targetContainer)
		_ = command("docker", "network", "rm", targetNetwork)
	}()
	args := []string{"run", "-d", "--name", targetContainer, "--network", targetNetwork, "--network-alias", "owned-target", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=128m", "--cpus=0.5", "--user", "65532:65532", image, "internal", "owned-target-fixture", "--listen", "0.0.0.0:8080"}
	if err := command("docker", args...); err != nil {
		t.Fatal(err)
	}
	if err := waitContainer(context.Background(), "docker", targetContainer); err != nil {
		t.Fatal(err)
	}

	workspace := t.TempDir()
	runtime := ReferenceRuntime{Schema: "reference-runtime.v1", OCICommand: "docker", Image: image, Container: targetContainer, Network: targetNetwork, HostURL: "http://127.0.0.1:1", InternalURL: "http://owned-target:8080"}
	if err := WriteRuntime(RuntimePath(workspace), runtime); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(workspace, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lifecycle := model.TargetLifecycleConfig{Mode: "read_only"}
	budget := model.Budget{Requests: 17, Bytes: 1 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 30}
	condition := model.Condition{ID: "owned-local", PacingMillis: 0, Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}
	binding := model.RouteBinding{Path: "/catalog", Method: "GET", EndpointType: "document", Provenance: "owned lifecycle integration fixture", Confidence: "high", Parameters: []string{}}
	cells := []model.Cell{
		{ID: "000000000000000000000001", Kind: "attack", ScenarioID: "oat-011-catalog-scraping", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R0", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Budget: budget, PlanState: "planned"},
		{ID: "000000000000000000000002", Kind: "attack", ScenarioID: "oat-011-catalog-scraping", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Budget: budget, PlanState: "planned"},
		{ID: "000000000000000000000003", RunSetID: "111111111111111111111111", Trial: 1, Kind: "attack", ScenarioID: "oat-011-catalog-scraping", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R3", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Budget: budget, PlanState: "planned"},
		{ID: "000000000000000000000004", RunSetID: "222222222222222222222222", Trial: 1, Kind: "baseline", CorpusStratum: "mobile-emulation", ScenarioID: "baseline-legitimate", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "human", Budget: budget, PlanState: "planned"},
		{ID: "000000000000000000000005", RunSetID: "333333333333333333333333", Trial: 1, Kind: "baseline", CorpusStratum: "privacy-strict", ScenarioID: "baseline-legitimate", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "human", Budget: budget, PlanState: "planned"},
		{ID: "000000000000000000000006", RunSetID: "444444444444444444444444", Trial: 1, Kind: "baseline", CorpusStratum: "accessibility-keyboard", ScenarioID: "baseline-legitimate", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{binding}, OAT: []string{"OAT-011"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "human", Budget: budget, PlanState: "planned"},
	}
	cfg := model.Config{
		Schema:    model.ConfigSchema,
		Target:    model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:1", InternalBaseURL: "http://owned-target:8080", Lifecycle: lifecycle},
		Detector:  model.DetectorConfig{Adapter: "generic-response"},
		Budgets:   model.Budget{Requests: 120, Bytes: 6 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 180},
		Health:    model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 3000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: keyPath, RetentionHours: 1, RedactHeaders: []string{"proxy-authorization", "x-botrange-cell"}, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: image},
	}
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "20261210T230000Z-000000000000", PlanID: strings.Repeat("0", 64), BotRangeVersion: "integration", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("0", 64), Target: model.TargetState{Mode: model.TargetLocal, BaseURL: cfg.Target.BaseURL, Build: "owned-fixture", StateDigest: "not_applicable", Lifecycle: lifecycle}, Detector: model.DetectorEnv{Adapter: "generic-response", Version: "1", ConfigDigest: strings.Repeat("0", 64), Capabilities: []string{"action"}}, Cells: cells, EvidenceHashes: []model.NamedHash{}}
	configPath := filepath.Join(workspace, "config.yaml")
	if err := os.WriteFile(configPath, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runOutput, err := Execute(context.Background(), cfg, manifest, configPath, filepath.Join(workspace, "run"))
	if err != nil {
		t.Fatal(err)
	}
	if len(runOutput.Errors) != 0 || len(runOutput.Results) != 6 {
		t.Fatalf("OCI results=%+v errors=%v", runOutput.Results, runOutput.Errors)
	}
	seen := map[string]bool{}
	for _, result := range runOutput.Results {
		seen[result.Cell.Runtime] = true
		if result.Verdict.State != "observed" || result.Verdict.Action != "allow" || result.StateReset != "not_applicable" || result.Mutations != 0 {
			evidence := []byte("unavailable")
			for _, artifact := range result.Evidence {
				if artifact.Kind == "finding-shareable" {
					if payload, readErr := os.ReadFile(artifact.Path); readErr == nil {
						evidence = payload
					}
					break
				}
			}
			t.Fatalf("runtime %s result=%+v\nshareable evidence=%s", result.Cell.Runtime, result, evidence)
		}
		if result.Cell.Runtime == "R3" {
			var payload struct {
				Observations []model.HTTPObservation `json:"observations"`
			}
			for _, artifact := range result.Evidence {
				if artifact.Kind != "finding-shareable" {
					continue
				}
				data, readErr := os.ReadFile(artifact.Path)
				if readErr != nil {
					t.Fatalf("read R3 runtime evidence: %v", readErr)
				}
				if decodeErr := json.Unmarshal(data, &payload); decodeErr != nil {
					t.Fatalf("decode R3 runtime evidence: %v", decodeErr)
				}
			}
			minHistory, maxHistory, runtimeCount := int(^uint(0)>>1), 0, 0
			for index, observation := range payload.Observations {
				if observation.Sequence != index+1 {
					t.Fatalf("R3 observation sequence[%d]=%d, want %d", index, observation.Sequence, index+1)
				}
				if observation.Runtime == nil {
					continue
				}
				runtimeCount++
				value := observation.Runtime
				if value.Runtime != "R3" || value.Profile != "hardened-browser-automation-v1" || value.Implementation != "Chromium" || value.ImplementationVer == "" || value.NavigatorWebdriver != "undefined" || !strings.Contains(value.UserAgent, "Chrome/") {
					t.Fatalf("unexpected R3 runtime evidence: %+v", value)
				}
				if value.HistoryEntries < minHistory {
					minHistory = value.HistoryEntries
				}
				if value.HistoryEntries > maxHistory {
					maxHistory = value.HistoryEntries
				}
			}
			if runtimeCount < 2 || maxHistory <= minHistory {
				t.Fatalf("R3 history behavior was not observed: count=%d min=%d max=%d", runtimeCount, minHistory, maxHistory)
			}
		}
		if result.Cell.CorpusStratum != "" {
			observations := readShareableObservations(t, result)
			switch result.Cell.CorpusStratum {
			case "mobile-emulation":
				if !runtimeObservationMatches(observations, func(value *model.RuntimeObservation) bool {
					return value.DeviceClass == "mobile" && value.MobileEmulation && value.TouchEmulation && value.DeviceScaleFactor == 3 && value.MaxTouchPoints >= 1 && value.Platform == "Android" && strings.Contains(value.UserAgent, "Mobile") && value.ScreenWidth == 390 && value.ScreenHeight == 844
				}) {
					t.Fatalf("mobile emulation evidence missing: %+v", observations)
				}
			case "privacy-strict":
				if !runtimeObservationMatches(observations, func(value *model.RuntimeObservation) bool {
					return strings.Join(value.PrivacySignals, ",") == "dnt,sec-gpc"
				}) || !responseHeaderObserved(observations, "X-Target-Observed-DNT", "1") || !responseHeaderObserved(observations, "X-Target-Observed-Sec-GPC", "1") {
					t.Fatalf("privacy evidence missing: %+v", observations)
				}
			case "accessibility-keyboard":
				if !runtimeObservationMatches(observations, func(value *model.RuntimeObservation) bool {
					return strings.Join(value.InputMethods, ",") == "keyboard-tab" && value.KeyboardEvents >= 1 && value.KeyboardEvents <= 4 && value.ActiveElement == "A"
				}) {
					t.Fatalf("keyboard interaction evidence missing: %+v", observations)
				}
			}
		}
	}
	if !seen["R0"] || !seen["R2"] || !seen["R3"] {
		t.Fatalf("runtime coverage=%v", seen)
	}
	logs, err := output("docker", "logs", targetContainer)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/_botrange/state", "/_botrange/reset", "/assets/botd.esm.js"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("reference-only request %s reached owned target logs: %s", forbidden, logs)
		}
	}
	if !strings.Contains(logs, `"path":"/catalog"`) || !strings.Contains(logs, `"path":"/"`) {
		t.Fatalf("expected R0 and R2 target traffic missing from logs: %s", logs)
	}

	missingCell := cells[1]
	missingCell.ID = "000000000000000000000004"
	missingLifecycle := model.TargetLifecycleConfig{
		Mode:  "managed",
		Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/fixture/missing-reset", ExpectedStatuses: []int{http.StatusOK}},
		State: &model.TargetStateAssertion{Method: "GET", Path: "/fixture/missing-state", DigestHeader: "X-Fixture-State", ExpectedStatuses: []int{http.StatusOK}},
	}
	missingConfig := cfg
	missingConfig.Target.Lifecycle = missingLifecycle
	missingConfig.Budgets.Mutations = 1
	missingCell.Budget.Mutations = 1
	missingManifest := manifest
	missingManifest.RunID = "20261210T230000Z-000000000001"
	missingManifest.Target.Lifecycle = missingLifecycle
	missingManifest.Cells = []model.Cell{missingCell}
	missingOutput, err := Execute(context.Background(), missingConfig, missingManifest, configPath, filepath.Join(workspace, "missing-lifecycle-run"))
	if err != nil {
		t.Fatal(err)
	}
	if len(missingOutput.Errors) != 0 || len(missingOutput.Results) != 1 {
		t.Fatalf("missing lifecycle results=%+v errors=%v", missingOutput.Results, missingOutput.Errors)
	}
	missingResult := missingOutput.Results[0]
	if missingResult.Verdict.State != "unavailable" || missingResult.StateReset != "unverified" || !strings.Contains(missingResult.Verdict.Reason, "state assertion returned status 404") {
		t.Fatalf("missing lifecycle result=%+v", missingResult)
	}
	afterMissingLogs, err := output("docker", "logs", targetContainer)
	if err != nil {
		t.Fatal(err)
	}
	missingLogDelta := strings.TrimPrefix(afterMissingLogs, logs)
	if !strings.Contains(missingLogDelta, `"path":"/fixture/missing-state"`) {
		t.Fatalf("managed lifecycle preflight did not reach configured state hook: %s", missingLogDelta)
	}
	for _, forbidden := range []string{`"path":"/"`, `"path":"/catalog"`, `"path":"/fixture/missing-reset"`} {
		if strings.Contains(missingLogDelta, forbidden) {
			t.Fatalf("scenario or reset traffic started after missing managed state hook %s: %s", forbidden, missingLogDelta)
		}
	}
}

func readShareableObservations(t *testing.T, result model.CellResult) []model.HTTPObservation {
	t.Helper()
	for _, artifact := range result.Evidence {
		if artifact.Kind != "finding-shareable" {
			continue
		}
		data, err := os.ReadFile(artifact.Path)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Observations []model.HTTPObservation `json:"observations"`
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			t.Fatal(err)
		}
		return payload.Observations
	}
	t.Fatal("shareable evidence was missing")
	return nil
}

func runtimeObservationMatches(observations []model.HTTPObservation, predicate func(*model.RuntimeObservation) bool) bool {
	for _, observation := range observations {
		if observation.Runtime != nil && predicate(observation.Runtime) {
			return true
		}
	}
	return false
}

func responseHeaderObserved(observations []model.HTTPObservation, name, value string) bool {
	for _, observation := range observations {
		if observation.ResponseHeaders.Get(name) == value {
			return true
		}
	}
	return false
}
