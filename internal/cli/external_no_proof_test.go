package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/investigationrun"
	"github.com/webdecoy/botrange/internal/model"
	"gopkg.in/yaml.v3"
)

func TestExternalInvestigationReachesExecutorWithoutDomainProof(t *testing.T) {
	dir := t.TempDir()
	init := newInit()
	init.SetArgs([]string{"--workspace", dir, "--no-start"})
	if err := init.Execute(); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Target = model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://authorized-customer.invalid", Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}}
	cfg.Dimensions.Controllers = []string{"model"}
	cfg.Model = model.ModelConfig{Mode: "interactive_host", Provider: "codex", Name: "gpt-daybreak-blue-latest", ReasoningEffort: "medium", Credentials: model.ModelCredentials{Source: "none"}, Limits: model.ModelLimits{MaxTurns: 3, MaxInputTokens: 4000, MaxOutputTokens: 1000, TimeoutSeconds: 30}}
	data, _ := yaml.Marshal(cfg)
	if err := os.WriteFile(cfgPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	profile, _, err := investigation.ReadProfile("../../testdata/investigation-profile.yaml")
	if err != nil {
		t.Fatal(err)
	}
	profile.Target.Origin = cfg.Target.BaseURL
	data, _ = yaml.Marshal(profile)
	profilePath := filepath.Join(dir, "profile.yaml")
	os.WriteFile(profilePath, data, 0600)
	reached := errors.New("executor reached without ownership network calls")
	deps := investigateDependencies{now: time.Now, newExecutor: func(got model.Config, _ investigationrun.Options) (investigation.Executor, error) {
		if got.Target.VerificationNonce != "" {
			t.Fatal("unexpected proof nonce")
		}
		return nil, reached
	}}
	command := newInvestigateWith(deps)
	command.SetArgs([]string{"--config", cfgPath, "--profile", profilePath, "--target-revision", profile.Target.Revision})
	if err := command.Execute(); !errors.Is(err, reached) {
		t.Fatalf("external execution blocked before executor: %v", err)
	}
	// An optional supplied nonce still has a valid format, but is not required.
	cfg.Target.VerificationNonce = "short"
	if err := config.Validate(cfg); err == nil {
		t.Fatal("malformed optional nonce accepted")
	}
}
