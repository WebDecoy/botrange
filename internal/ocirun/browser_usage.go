package ocirun

import (
	"encoding/json"
	"errors"
	"strings"
)

// applyGatewayUsage replaces incomplete worker counts with gateway totals.
// This includes document loads, challenge requests, assets and lifecycle hooks.
func applyGatewayUsage(output *RunOutput, logs string) error {
	type usage struct {
		Message   string `json:"msg"`
		CellID    string `json:"cell_id"`
		Requests  int    `json:"requests"`
		Bytes     int64  `json:"bytes"`
		Mutations int    `json:"mutations"`
		Active    int    `json:"active"`
	}
	records := map[string]usage{}
	for _, line := range strings.Split(logs, "\n") {
		var u usage
		if json.Unmarshal([]byte(line), &u) == nil && u.Message == "botrange-final-usage" {
			if _, exists := records[u.CellID]; exists {
				return errors.New("duplicate gateway usage record")
			}
			records[u.CellID] = u
		}
	}
	for i := range output.Results {
		r := &output.Results[i]
		u, ok := records[r.Cell.ID]
		if !ok || u.Active != 0 || u.Requests < r.Requests || u.Bytes < 0 || u.Mutations < r.Mutations {
			return errors.New("authoritative browser traffic accounting unavailable or incomplete")
		}
		r.Requests = u.Requests
		r.Bytes = u.Bytes
		r.Mutations = u.Mutations
	}
	return nil
}
