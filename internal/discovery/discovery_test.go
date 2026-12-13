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

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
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
			{Path: "/graphql", Method: "POST", AuthRequired: true, EndpointType: "graphql", Provenance: "test", Confidence: "high", DiscoveredVia: []string{"unit"}, Operations: []GraphQLOperation{{Type: "mutation", Name: "UpdateFixture", DocumentSHA256: strings.Repeat("a", 64), RequestState: "sent"}}},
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
		if binding.Selector == "authenticated-write-endpoints" && (binding.State != "bound" || len(binding.MatchedRoutes) != 1 || len(binding.MatchedRoutes[0].GraphQLOperations) != 1 || binding.MatchedRoutes[0].GraphQLOperations[0].Name != "UpdateFixture") {
			t.Fatalf("GraphQL operation binding not preserved: %+v", binding)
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
		case "/products/{product_id}":
			product = route
		}
	}
	if expedite.Method != "POST" || !expedite.AuthRequired || len(expedite.Parameters) != 1 || expedite.Parameters[0] != "x-fixture-request" {
		t.Fatalf("unexpected authenticated operation: %+v", expedite)
	}
	if product.Method != "GET" || product.AuthRequired || len(product.Parameters) != 1 || product.Parameters[0] != "product_id" {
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

func TestObserveDiscoveryRejectsGraphQLWriteFlagsBeforeTraffic(t *testing.T) {
	_, err := Crawl(context.Background(), Input{Options: Options{
		MaxDepth: 1, MaxRoutes: 10, MaxChildren: 2, Timeout: time.Second, GraphQLWrites: true,
	}})
	if err == nil || err.Error() != "GraphQL write discovery and introspection require standard or aggressive posture" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAuthenticatedWritesRequireAuthenticatedHigherPostureBeforeTraffic(t *testing.T) {
	_, err := Crawl(context.Background(), Input{Options: Options{
		MaxDepth: 1, MaxRoutes: 10, MaxChildren: 2, Timeout: time.Second, AuthWrites: true,
	}})
	if err == nil || err.Error() != "authenticated write discovery requires an authenticated standard or aggressive crawl" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAuthenticatedRESTWritesFailClosedUnlessExplicitlyAuthorized(t *testing.T) {
	paused := &fetch.EventRequestPaused{ResourceType: network.ResourceTypeFetch, Request: &network.Request{
		URL: "http://reference:8080/api/account/preferences-preview", Method: "POST", Headers: network.Headers{"Content-Type": "application/json", "Cookie": "session=redacted"}, HasPostData: true,
		PostDataEntries: []*network.PostDataEntry{{Bytes: []byte(`{"fixture":"synthetic-preview"}`)}},
	}}
	base := &url.URL{Scheme: "http", Host: "reference:8080"}
	blockedCollector := &networkCollector{base: base, options: Options{Posture: "standard", Authenticated: true}}
	route, keep, blocked, reason := blockedCollector.inspect(paused)
	if !keep || !blocked || reason == "" || route.RequestState != "blocked" || route.Reason == "" || !route.AuthRequired {
		t.Fatalf("authenticated REST write did not fail closed: keep=%t blocked=%t reason=%q route=%+v", keep, blocked, reason, route)
	}
	for _, view := range selectorCoverage([]Route{route}) {
		if view.Selector == "authenticated-write-endpoints" && view.State != "unbound" {
			t.Fatalf("blocked route bound an authenticated write selector: %+v", view)
		}
	}
	allowedCollector := &networkCollector{base: base, options: Options{Posture: "standard", Authenticated: true, AuthWrites: true}}
	route, keep, blocked, reason = allowedCollector.inspect(paused)
	if !keep || blocked || reason != "" || route.RequestState != "sent" || !route.AuthRequired {
		t.Fatalf("explicit authenticated REST write was not continued: keep=%t blocked=%t reason=%q route=%+v", keep, blocked, reason, route)
	}
	for _, view := range selectorCoverage([]Route{route}) {
		if view.Selector == "authenticated-write-endpoints" && view.State != "bound" {
			t.Fatalf("sent authenticated write was not bound: %+v", view)
		}
	}
	paused.Request.Headers = network.Headers{"Content-Type": "application/json"}
	_, keep, blocked, _ = allowedCollector.inspect(paused)
	if !keep || !blocked {
		t.Fatal("write without request authentication material was continued")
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

func TestObservedGraphQLOperationsRefineSuppliedEndpointMetadata(t *testing.T) {
	routes := mergeRoutes([]Route{
		{Path: "/graphql", Method: "POST", EndpointType: "openapi", Provenance: "supplied", Confidence: "high", DiscoveredVia: []string{"openapi"}},
		{Path: "/graphql", Method: "POST", AuthRequired: true, EndpointType: "graphql", Provenance: "observed", Confidence: "medium", DiscoveredVia: []string{"fetch"}, Operations: []GraphQLOperation{{Type: "query", Name: "Catalog", RequestState: "sent"}}},
	})
	if len(routes) != 1 || routes[0].EndpointType != "graphql" || !routes[0].AuthRequired || len(routes[0].Operations) != 1 {
		t.Fatalf("observed GraphQL metadata was lost during merge: %+v", routes)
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

func TestGraphQLRequestMetadataExcludesDocumentAndVariables(t *testing.T) {
	requestURL, _ := url.Parse("http://reference:8080/graphql?client=fixture")
	body := []byte(`{"query":"query CatalogSummary($token: String!) { products { id name } }","operationName":"CatalogSummary","variables":{"token":"must-not-persist"}}`)
	collector := &networkCollector{base: &url.URL{Scheme: "http", Host: "reference:8080"}, options: Options{Posture: "observe"}}
	route, keep, blocked, reason := collector.inspect(&fetch.EventRequestPaused{
		ResourceType: network.ResourceTypeFetch,
		Request:      &network.Request{URL: requestURL.String(), Method: "POST", Headers: network.Headers{"Content-Type": "application/json", "Authorization": "Bearer secret"}, HasPostData: true, PostDataEntries: []*network.PostDataEntry{{Bytes: body}}},
	})
	if !keep || blocked || reason != "" || route.EndpointType != "graphql" || route.Path != "/graphql" || route.Method != "POST" || !route.AuthRequired {
		t.Fatalf("unexpected GraphQL capture: keep=%t blocked=%t reason=%q route=%+v", keep, blocked, reason, route)
	}
	if len(route.Operations) != 1 || route.Operations[0].Type != "query" || route.Operations[0].Name != "CatalogSummary" || route.Operations[0].RequestState != "sent" || len(route.Operations[0].DocumentSHA256) != 64 {
		t.Fatalf("unexpected operation metadata: %+v", route.Operations)
	}
	encoded, _ := json.Marshal(route)
	if strings.Contains(string(encoded), "must-not-persist") || strings.Contains(string(encoded), "products { id") || strings.Contains(string(encoded), "Bearer secret") {
		t.Fatalf("GraphQL document, variables, or authorization leaked: %s", encoded)
	}
}

func TestDiscoveredRouteKeyDropsQueryValuesButRetainsParameterNames(t *testing.T) {
	value, _ := url.Parse("https://example.test/search?q=private-value&token=secret")
	if got := routeKey(value); got != "/search" {
		t.Fatalf("route key retained query values: %q", got)
	}
	parameters := queryParameters(value)
	if len(parameters) != 2 || parameters[0] != "q" || parameters[1] != "token" {
		t.Fatalf("query parameter names not retained: %+v", parameters)
	}
}

func TestGraphQLMutationAndIntrospectionFailClosedWithoutExplicitFlags(t *testing.T) {
	base := &url.URL{Scheme: "http", Host: "reference:8080"}
	for _, test := range []struct {
		name string
		body string
	}{
		{"mutation", `{"query":"mutation CreateOrder { createOrder { id } }"}`},
		{"introspection", `{"query":"query SchemaProbe { __schema { queryType { name } } }"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			collector := &networkCollector{base: base, options: Options{Posture: "observe"}}
			route, keep, blocked, reason := collector.inspect(&fetch.EventRequestPaused{ResourceType: network.ResourceTypeXHR, Request: &network.Request{
				URL: "http://reference:8080/graphql", Method: "POST", Headers: network.Headers{"Content-Type": "application/json"}, HasPostData: true,
				PostDataEntries: []*network.PostDataEntry{{Bytes: []byte(test.body)}},
			}})
			if !keep || !blocked || reason == "" || len(route.Operations) != 1 || route.Operations[0].RequestState != "blocked" || route.Operations[0].Reason == "" {
				t.Fatalf("unsafe GraphQL operation was not retained as blocked: keep=%t blocked=%t reason=%q route=%+v", keep, blocked, reason, route)
			}
		})
	}
}

func TestGraphQLMutationRequiresBothHigherPostureAndExplicitFlag(t *testing.T) {
	body := []byte(`{"query":"mutation UpdateFixture { updateFixture { id } }","operationName":"UpdateFixture"}`)
	paused := &fetch.EventRequestPaused{ResourceType: network.ResourceTypeFetch, Request: &network.Request{
		URL: "http://reference:8080/graphql", Method: "POST", Headers: network.Headers{"Content-Type": "application/json", "Cookie": "session=redacted"}, HasPostData: true,
		PostDataEntries: []*network.PostDataEntry{{Bytes: body}},
	}}
	base := &url.URL{Scheme: "http", Host: "reference:8080"}
	collector := &networkCollector{base: base, options: Options{Posture: "standard", GraphQLWrites: true}}
	route, keep, blocked, reason := collector.inspect(paused)
	if !keep || blocked || reason != "" || !route.AuthRequired || len(route.Operations) != 1 || route.Operations[0].RequestState != "sent" {
		t.Fatalf("explicit higher-posture mutation was not captured correctly: keep=%t blocked=%t reason=%q route=%+v", keep, blocked, reason, route)
	}
	views := selectorCoverage([]Route{route})
	for _, view := range views {
		if view.Selector == "authenticated-write-endpoints" && view.State != "bound" {
			t.Fatalf("sent authenticated GraphQL mutation was not bound: %+v", view)
		}
	}
}

func TestGraphQLLexerIgnoresIntrospectionNamesInsideStringsAndComments(t *testing.T) {
	operation := parseGraphQLDocument("# __schema\nquery Safe { search(value: \"__type\") { id } }", "")
	if operation.Type != "query" || operation.Name != "Safe" || operation.Introspection {
		t.Fatalf("unexpected lexical metadata: %+v", operation)
	}
}

func TestGraphQLMutationAfterFragmentAndUnknownPersistedOperationFailClosed(t *testing.T) {
	operation := parseGraphQLDocument("fragment Fields on Order { id } mutation CreateOrder { createOrder { ...Fields } }", "CreateOrder")
	if operation.Type != "mutation" || operation.Name != "CreateOrder" {
		t.Fatalf("mutation after fragment was not classified conservatively: %+v", operation)
	}
	base := &url.URL{Scheme: "http", Host: "reference:8080"}
	collector := &networkCollector{base: base, options: Options{Posture: "observe"}}
	route, keep, blocked, _ := collector.inspect(&fetch.EventRequestPaused{ResourceType: network.ResourceTypeFetch, Request: &network.Request{
		URL: "http://reference:8080/graphql", Method: "POST", Headers: network.Headers{"Content-Type": "application/json"}, HasPostData: true,
		PostDataEntries: []*network.PostDataEntry{{Bytes: []byte(`{"operationName":"PersistedOperation","extensions":{"persistedQuery":{"sha256Hash":"fixture"}}}`)}},
	}})
	if !keep || !blocked || len(route.Operations) != 1 || route.Operations[0].Type != "unknown" || route.Operations[0].RequestState != "blocked" {
		t.Fatalf("unknown persisted operation did not fail closed: keep=%t blocked=%t route=%+v", keep, blocked, route)
	}
}

func TestMixedGraphQLBatchMarksEveryOperationBlocked(t *testing.T) {
	body := []byte(`[{"query":"query Catalog { products { id } }","operationName":"Catalog"},{"query":"mutation CreateOrder { createOrder { id } }","operationName":"CreateOrder"}]`)
	collector := &networkCollector{base: &url.URL{Scheme: "http", Host: "reference:8080"}, options: Options{Posture: "observe"}}
	route, keep, blocked, _ := collector.inspect(&fetch.EventRequestPaused{ResourceType: network.ResourceTypeFetch, Request: &network.Request{
		URL: "http://reference:8080/graphql", Method: "POST", Headers: network.Headers{"Content-Type": "application/json"}, HasPostData: true,
		PostDataEntries: []*network.PostDataEntry{{Bytes: body}},
	}})
	if !keep || !blocked || len(route.Operations) != 2 {
		t.Fatalf("mixed batch was not captured as blocked: keep=%t blocked=%t route=%+v", keep, blocked, route)
	}
	for _, operation := range route.Operations {
		if operation.RequestState != "blocked" || operation.Reason == "" {
			t.Fatalf("batched operation did not inherit request block: %+v", route.Operations)
		}
	}
}

func TestPublicCatalogFallsBackToServedPublicReads(t *testing.T) {
	routes := []Route{
		{Path: "/", Method: "GET", EndpointType: "document", Status: 200},
		{Path: "/product/edge-sensor/", Method: "GET", EndpointType: "document", Status: 200},
		{Path: "/account", Method: "GET", EndpointType: "document", Status: 403, AuthRequired: true},
		{Path: "/missing", Method: "GET", EndpointType: "document", Status: 404},
		{Path: "/contact", Method: "POST", EndpointType: "api", Status: 200},
	}
	matched := matchingRoutes(routes, "public-catalog")
	paths := []string{}
	for _, route := range matched {
		paths = append(paths, route.Path)
	}
	if strings.Join(paths, ",") != "/,/product/edge-sensor/" {
		t.Fatalf("fallback bound the wrong routes: %v", paths)
	}
	// Conventional catalog paths still win when the target serves them.
	matched = matchingRoutes(append(routes, Route{Path: "/catalog", Method: "GET", EndpointType: "document", Status: 200}), "public-catalog")
	if len(matched) != 1 || matched[0].Path != "/catalog" {
		t.Fatalf("conventional catalog route did not take precedence: %+v", matched)
	}
	// Selectors without a fallback stay unbound.
	if got := matchingRoutes(routes, "fixed-footprinting-paths"); len(got) != 0 {
		t.Fatalf("fixed probe selector bound crawled pages: %+v", got)
	}
}

func TestEgressDenialHeaderIsCaseInsensitive(t *testing.T) {
	if got := egressDenialHeader(map[string]any{"x-botrange-egress-denial": "budget"}); got != "budget" {
		t.Fatalf("got %q", got)
	}
	if got := egressDenialHeader(map[string]any{"server": "cloudflare"}); got != "" {
		t.Fatalf("got %q", got)
	}
}
