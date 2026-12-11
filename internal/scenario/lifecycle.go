package scenario

import "github.com/webdecoy/botrange/internal/model"

var readOnlyActions = map[string]bool{
	"fetch-catalog":          true,
	"fetch-product":          true,
	"fetch-api-product":      true,
	"probe-public-path":      true,
	"benign-browse":          true,
	"rate-capped-search":     true,
	"assert-clean-reference": true,
}

var lifecycleActions = map[string]bool{
	"reset-reference":           true,
	"remove-synthetic-accounts": true,
	"assert-clean-reference":    true,
}

// RequiresManagedLifecycle reports whether a scenario can alter target state
// outside its explicit lifecycle directives. Unknown actions fail closed as
// stateful so contributor additions cannot silently enter read-only mode.
func RequiresManagedLifecycle(value model.Scenario) bool {
	for _, steps := range [][]model.Step{value.Setup, value.Steps, value.Cleanup} {
		for _, step := range steps {
			if lifecycleActions[step.Action] {
				continue
			}
			if step.Action == "investigation-route" && (step.Params["method"] == "GET" || step.Params["method"] == "HEAD") {
				continue
			}
			if !readOnlyActions[step.Action] {
				return true
			}
		}
	}
	return false
}

func IsLifecycleAction(action string) bool {
	return lifecycleActions[action]
}
