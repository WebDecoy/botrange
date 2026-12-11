package cli

import (
	"errors"
	"strings"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
)

type modelFlags struct {
	reasoningEffort                           string
	mode, provider, name, endpoint            string
	credentialEnv, keychainService            string
	keychainAccount, keychain                 string
	maxTurns, maxInputTokens, maxOutputTokens int
	timeoutSeconds                            int
}

func (f *modelFlags) bind(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.reasoningEffort, "model-reasoning-effort", "", "Codex investigation reasoning effort: low, medium or high")
	cmd.Flags().StringVar(&f.mode, "model-mode", "", "override model mode (interactive_host uses the controlled host broker)")
	cmd.Flags().StringVar(&f.provider, "model-provider", "", "override model provider (interactive_host supports openai, lmstudio, or codex for investigate)")
	cmd.Flags().StringVar(&f.name, "model", "", "override provider model identifier")
	cmd.Flags().StringVar(&f.endpoint, "model-endpoint", "", "LM Studio loopback Responses endpoint")
	cmd.Flags().StringVar(&f.credentialEnv, "model-credential-env", "", "environment variable containing the provider credential")
	cmd.Flags().StringVar(&f.keychainService, "model-keychain-service", "", "macOS Keychain generic-password service")
	cmd.Flags().StringVar(&f.keychainAccount, "model-keychain-account", "", "macOS Keychain generic-password account")
	cmd.Flags().StringVar(&f.keychain, "model-keychain", "", "optional macOS Keychain file")
	cmd.Flags().IntVar(&f.maxTurns, "model-max-turns", 0, "maximum provider turns for each model cell")
	cmd.Flags().IntVar(&f.maxInputTokens, "model-max-input-tokens", 0, "maximum cumulative provider input tokens for each model cell")
	cmd.Flags().IntVar(&f.maxOutputTokens, "model-max-output-tokens", 0, "maximum cumulative provider output tokens for each model cell")
	cmd.Flags().IntVar(&f.timeoutSeconds, "model-timeout-seconds", 0, "maximum provider session time for each model cell")
}

func (f *modelFlags) any(cmd *cobra.Command) bool {
	for _, name := range []string{"model-reasoning-effort", "model-mode", "model-provider", "model", "model-endpoint", "model-credential-env", "model-keychain-service", "model-keychain-account", "model-keychain", "model-max-turns", "model-max-input-tokens", "model-max-output-tokens", "model-timeout-seconds"} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

func (f *modelFlags) apply(cmd *cobra.Command, cfg *model.Config) error {
	changed := func(name string) bool { return cmd.Flags().Changed(name) }
	envChanged := changed("model-credential-env")
	keychainChanged := changed("model-keychain-service") || changed("model-keychain-account") || changed("model-keychain")
	if envChanged && keychainChanged {
		return errors.New("model environment and macOS Keychain credential flags are mutually exclusive")
	}
	if changed("model-mode") {
		cfg.Model.Mode = strings.TrimSpace(f.mode)
		if cfg.Model.Mode == "interactive_host" {
			cfg.Model.ActionTraceFile = ""
			cfg.Model.ActionTraceSHA256 = ""
			cfg.Model.ControllerImage = ""
			cfg.Model.Settings = nil
			if cfg.Model.Limits == (model.ModelLimits{}) {
				cfg.Model.Limits = model.ModelLimits{MaxTurns: 8, MaxInputTokens: 24000, MaxOutputTokens: 4000, TimeoutSeconds: min(120, cfg.Budgets.TimeoutSec)}
			}
		}
	}
	if changed("model-provider") {
		cfg.Model.Provider = strings.TrimSpace(f.provider)
		if cfg.Model.Provider != "codex" {
			cfg.Model.ReasoningEffort = ""
		}
		if cfg.Model.Provider == "lmstudio" {
			if !envChanged && !keychainChanged {
				cfg.Model.Credentials = model.ModelCredentials{Source: "none"}
			}
			if cfg.Model.Endpoint == "" && !changed("model-endpoint") {
				cfg.Model.Endpoint = model.DefaultLMStudioEndpoint
			}
		} else if cfg.Model.Provider == "codex" {
			cfg.Model.Endpoint = ""
			cfg.Model.Credentials = model.ModelCredentials{Source: "none"}
		} else if cfg.Model.Provider == "openai" {
			cfg.Model.Endpoint = ""
		}
	}
	if changed("model-reasoning-effort") {
		cfg.Model.ReasoningEffort = strings.TrimSpace(f.reasoningEffort)
	}
	if cfg.Model.Provider == "codex" && cmd.Name() != "investigate" {
		return errors.New("codex provider currently supports investigate only")
	}
	if changed("model") {
		cfg.Model.Name = strings.TrimSpace(f.name)
	}
	if changed("model-endpoint") {
		cfg.Model.Endpoint = strings.TrimSpace(f.endpoint)
	}
	if envChanged {
		cfg.Model.Credentials = model.ModelCredentials{Source: "environment", EnvironmentVariable: strings.TrimSpace(f.credentialEnv)}
	}
	if keychainChanged {
		credentials := cfg.Model.Credentials
		if credentials.Source != "macos-keychain" {
			credentials = model.ModelCredentials{Source: "macos-keychain"}
		}
		if changed("model-keychain-service") {
			credentials.Service = strings.TrimSpace(f.keychainService)
		}
		if changed("model-keychain-account") {
			credentials.Account = strings.TrimSpace(f.keychainAccount)
		}
		if changed("model-keychain") {
			credentials.Keychain = strings.TrimSpace(f.keychain)
		}
		cfg.Model.Credentials = credentials
	}
	if changed("model-max-turns") {
		cfg.Model.Limits.MaxTurns = f.maxTurns
	}
	if changed("model-max-input-tokens") {
		cfg.Model.Limits.MaxInputTokens = f.maxInputTokens
	}
	if changed("model-max-output-tokens") {
		cfg.Model.Limits.MaxOutputTokens = f.maxOutputTokens
	}
	if changed("model-timeout-seconds") {
		cfg.Model.Limits.TimeoutSeconds = f.timeoutSeconds
	}
	return config.Validate(*cfg)
}
