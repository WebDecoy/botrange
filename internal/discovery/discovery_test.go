package discovery

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelectorCoverageKeepsUnboundDenominatorVisible(t *testing.T) {
	views := selectorCoverage([]Route{{Path: "/catalog", Method: "GET"}, {Path: "/products/1", Method: "GET"}})
	states := map[string]SelectorCoverage{}
	for _, view := range views {
		states[view.Selector] = view
	}
	if states["login-form"].State != "unbound" || states["public-catalog"].State != "bound" || states["fixed-footprinting-paths"].State != "unbound" {
		t.Fatalf("unexpected coverage: %+v", states)
	}
	if states["login-form"].Reason == "" || states["fixed-footprinting-paths"].Reason == "" {
		t.Fatal("unbound selectors need an explicit fixed-denominator reason")
	}
}

func TestReadPlanRecomputesBindingsAndPinsSource(t *testing.T) {
	doc, err := Crawl(context.Background(), Input{
		TargetURL: "http://reference:8080", OutputOrigin: "https://example.test",
		Options: Options{MaxDepth: 1, MaxRoutes: 10, MaxChildren: 2, Timeout: time.Second},
		SuppliedRoutes: []Route{
			{Path: "/catalog", Method: "GET", EndpointType: "openapi", Provenance: "test", Confidence: "high", DiscoveredVia: []string{"unit"}},
			{Path: "/login", Method: "POST", EndpointType: "openapi", Provenance: "test", Confidence: "high", DiscoveredVia: []string{"unit"}},
		}, SuppliedOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "discovery.json")
	if err := Write(path, doc); err != nil {
		t.Fatal(err)
	}
	plan, err := ReadPlan(path, "https://example.test/base")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.SourceSHA256) != 64 || plan.TargetOrigin != "https://example.test" || len(plan.Selectors) != len(selectorDefinitions()) {
		t.Fatalf("incomplete planner projection: %+v", plan)
	}
	for _, binding := range plan.Selectors {
		if binding.Selector == "login-form" && (binding.State != "bound" || len(binding.MatchedRoutes) != 1 || binding.MatchedRoutes[0].Method != "POST") {
			t.Fatalf("login binding not preserved: %+v", binding)
		}
	}

	doc.Selectors[0].State = "bound"
	doc.Selectors[0].MatchedRoutes = []string{"/forged"}
	data, _ := json.Marshal(doc)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPlan(path, "https://example.test"); err == nil {
		t.Fatal("forged derived selector coverage was accepted")
	}
}

func TestReadOpenAPIExtractsRoutesParametersAndSecurity(t *testing.T) {
	routes, err := ReadOpenAPI(filepath.Join("..", "..", "testdata", "reference-openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 4 {
		t.Fatalf("got %d routes, want 4: %+v", len(routes), routes)
	}
	var expedite, product Route
	for _, route := range routes {
		switch route.Path {
		case "/expedite":
			expedite = route
		case "/products/{id}":
			product = route
		}
	}
	if expedite.Method != "POST" || !expedite.AuthRequired || len(expedite.Parameters) != 1 || expedite.Parameters[0] != "x-fixture-request" {
		t.Fatalf("unexpected authenticated operation: %+v", expedite)
	}
	if product.Method != "GET" || product.AuthRequired || len(product.Parameters) != 1 || product.Parameters[0] != "id" {
		t.Fatalf("unexpected public operation: %+v", product)
	}
}

func TestSuppliedOnlyDiscoveryDoesNotStartBrowser(t *testing.T) {
	doc, err := Crawl(context.Background(), Input{
		TargetURL:    "http://reference:8080",
		OutputOrigin: "https://example.test",
		Options: Options{
			MaxDepth:    1,
			MaxRoutes:   10,
			MaxChildren: 2,
			Timeout:     time.Second,
			Include:     []string{"^/catalog$"},
		},
		SuppliedRoutes: []Route{{
			Path:          "/catalog",
			Method:        "GET",
			EndpointType:  "openapi",
			Provenance:    "test",
			Confidence:    "high",
			DiscoveredVia: []string{"unit test"},
		}},
		SuppliedOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !doc.NonScoring || doc.Coverage.ObservedRoutes != 0 || doc.Coverage.SuppliedRoutes != 1 || len(doc.Routes) != 1 {
		t.Fatalf("unexpected supplied-only document: %+v", doc)
	}
	if doc.Coverage.PlannedSelectors != len(doc.Selectors) || doc.Coverage.BoundSelectors != 1 {
		t.Fatalf("unexpected coverage: %+v", doc.Coverage)
	}
}

func TestObserveDiscoveryRejectsClickSelectorsBeforeTraffic(t *testing.T) {
	_, err := Crawl(context.Background(), Input{Options: Options{
		MaxDepth:       1,
		MaxRoutes:      10,
		MaxChildren:    2,
		Timeout:        time.Second,
		ClickSelectors: []string{"#buy"},
	}})
	if err == nil || err.Error() != "click selectors require standard or aggressive posture and an explicit action allowlist" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStateMergeRetainsDistinctSameURLStates(t *testing.T) {
	routes := mergeRoutes([]Route{
		{Path: "/spa", Method: "GET", StateDigest: strings.Repeat("a", 64), DiscoveredVia: []string{"initial"}, Parameters: []string{}},
		{Path: "/spa", Method: "GET", StateDigest: strings.Repeat("b", 64), DiscoveredVia: []string{"click"}, Parameters: []string{}},
		{Path: "/spa", Method: "GET", StateDigest: strings.Repeat("b", 64), DiscoveredVia: []string{"repeat"}, Parameters: []string{}},
	})
	if len(routes) != 2 {
		t.Fatalf("same-URL states were collapsed or duplicated: %+v", routes)
	}
	if len(routes[1].DiscoveredVia) != 2 {
		t.Fatalf("same state provenance was not merged: %+v", routes[1])
	}
}

func TestClickTargetValidationIsStructuralAndSameOrigin(t *testing.T) {
	base, _ := url.Parse("https://example.test")
	if err := validateClickTarget(clickTarget{Count: 1, Interactable: true, Href: "https://example.test/spa"}, base); err != nil {
		t.Fatal(err)
	}
	for _, target := range []clickTarget{
		{Count: 2, Interactable: true},
		{Count: 1, Interactable: false},
		{Count: 1, Interactable: true, Disabled: true},
		{Count: 1, Interactable: true, Href: "https://outside.invalid/"},
		{Count: 1, Interactable: true, FormAction: "https://outside.invalid/submit"},
	} {
		if err := validateClickTarget(target, base); err == nil {
			t.Fatalf("unsafe click target was accepted: %+v", target)
		}
	}
}
