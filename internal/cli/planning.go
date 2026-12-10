package cli

import (
	"time"

	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/planner"
)

func buildManifest(cfg model.Config, scenarios []model.Scenario, now time.Time, discoveryPath string) (model.Manifest, error) {
	if discoveryPath == "" {
		return planner.Build(cfg, scenarios, Version, now)
	}
	plan, err := discovery.ReadPlan(discoveryPath, cfg.Target.BaseURL)
	if err != nil {
		return model.Manifest{}, err
	}
	return planner.Build(cfg, scenarios, Version, now, plan)
}
