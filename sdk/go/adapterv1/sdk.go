package adapterv1

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	validClassifications = []string{"human", "automation", "unknown"}
	validIdentities      = []string{"not_presented", "verified", "invalid", "unresolved"}
	validActions         = []string{"allow", "monitor", "challenge", "throttle", "block", "unknown"}
	validStates          = []string{"observed", "unavailable", "not_applicable", "skipped", "adapter_error", "target_error", "invalid_run"}
)

func ValidateDeclaration(value *Declaration) error {
	if value == nil || value.Schema != "detector.v1" || value.Name == "" || value.Version == "" {
		return errors.New("declaration requires detector.v1, name, and version")
	}
	if len(value.EvidencePlanes) == 0 || len(value.ApplicableRuntimes) == 0 || len(value.ApplicableOat) == 0 {
		return errors.New("declaration must state evidence planes, runtimes, and OAT applicability")
	}
	for _, runtime := range value.ApplicableRuntimes {
		if !slices.Contains([]string{"R0", "R1", "R2", "R3"}, runtime) {
			return fmt.Errorf("unsupported declared runtime %q", runtime)
		}
	}
	return nil
}

func ValidateEvaluateRequest(value *EvaluateRequest) error {
	if value == nil || value.Schema != "adapter-request.v1" || value.CellId == "" || value.Runtime == "" || len(value.Oat) == 0 {
		return errors.New("request requires adapter-request.v1, cell ID, runtime, and OAT")
	}
	for _, oat := range value.Oat {
		if len(oat) != 7 || !strings.HasPrefix(oat, "OAT-") {
			return fmt.Errorf("invalid OAT ID %q", oat)
		}
	}
	return nil
}

func ValidateVerdict(value *Verdict, cellID string) error {
	if value == nil || value.Schema != "verdict.v1" || value.CellId != cellID {
		return errors.New("verdict schema or cell binding is invalid")
	}
	if !slices.Contains(validClassifications, value.Classification) || !slices.Contains(validIdentities, value.Identity) || !slices.Contains(validActions, value.Action) || !slices.Contains(validStates, value.State) {
		return errors.New("verdict vocabulary is invalid")
	}
	if value.State != "observed" && value.Reason == "" {
		return errors.New("non-observed verdict requires an explicit reason")
	}
	if value.State != "observed" && (value.Classification != "unknown" || value.Action != "unknown") {
		return errors.New("non-observed verdict cannot fabricate classification or action")
	}
	return nil
}
