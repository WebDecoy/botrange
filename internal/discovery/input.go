package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxInputBytes = 4 << 20

var openAPIMethods = []string{"get", "head", "options", "post", "put", "patch", "delete"}

type openAPIDocument struct {
	OpenAPI  string                     `yaml:"openapi"`
	Security []map[string][]string      `yaml:"security"`
	Paths    map[string]openAPIPathItem `yaml:"paths"`
}

type openAPIPathItem struct {
	Parameters []openAPIParameter `yaml:"parameters"`
	Get        *openAPIOperation  `yaml:"get"`
	Head       *openAPIOperation  `yaml:"head"`
	Options    *openAPIOperation  `yaml:"options"`
	Post       *openAPIOperation  `yaml:"post"`
	Put        *openAPIOperation  `yaml:"put"`
	Patch      *openAPIOperation  `yaml:"patch"`
	Delete     *openAPIOperation  `yaml:"delete"`
}

type openAPIOperation struct {
	Parameters []openAPIParameter     `yaml:"parameters"`
	Security   *[]map[string][]string `yaml:"security"`
}

type openAPIParameter struct {
	Name string `yaml:"name"`
	Ref  string `yaml:"$ref"`
}

// ReadRouteMap reads a local discovery.v1 artifact as an explicitly supplied
// route map. It does not perform network I/O or treat discovery hints as facts.
func ReadRouteMap(path string) ([]Route, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxInputBytes+1))
	decoder.DisallowUnknownFields()
	var doc Document
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode supplied route map: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return nil, err
	}
	if doc.Schema != Schema {
		return nil, fmt.Errorf("supplied route map schema must be %q", Schema)
	}
	if len(doc.Routes) == 0 {
		return nil, errors.New("supplied route map has no routes")
	}
	routes := make([]Route, 0, len(doc.Routes))
	for _, route := range doc.Routes {
		if err := validateSuppliedRoute(route); err != nil {
			return nil, err
		}
		route.Provenance = "user-supplied discovery.v1 route map"
		route.DiscoveredVia = []string{"explicit --route-map input"}
		route.Status = 0
		route.StateDigest = ""
		routes = append(routes, route)
	}
	return routes, nil
}

// ReadOpenAPI extracts paths and operations from an explicitly supplied local
// OpenAPI 3 document. References are not resolved and no server URL is used.
func ReadOpenAPI(path string) ([]Route, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("OpenAPI input exceeds %d bytes", maxInputBytes)
	}
	var doc openAPIDocument
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode OpenAPI input: %w", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.") {
		return nil, fmt.Errorf("only OpenAPI 3.x documents are supported, got %q", doc.OpenAPI)
	}
	if len(doc.Paths) == 0 {
		return nil, errors.New("OpenAPI document has no paths")
	}
	paths := make([]string, 0, len(doc.Paths))
	for pathValue := range doc.Paths {
		paths = append(paths, pathValue)
	}
	sort.Strings(paths)
	routes := []Route{}
	for _, pathValue := range paths {
		item := doc.Paths[pathValue]
		if !strings.HasPrefix(pathValue, "/") || strings.ContainsAny(pathValue, "?#") {
			return nil, fmt.Errorf("OpenAPI path must be an absolute path without query or fragment: %q", pathValue)
		}
		for _, method := range openAPIMethods {
			operation := item.operation(method)
			if operation == nil {
				continue
			}
			parameters := parameterNames(item.Parameters, operation.Parameters)
			authRequired := len(doc.Security) > 0
			if operation.Security != nil {
				authRequired = len(*operation.Security) > 0
			}
			routes = append(routes, Route{
				Path:          pathValue,
				Method:        strings.ToUpper(method),
				AuthRequired:  authRequired,
				EndpointType:  "openapi",
				Provenance:    "user-supplied OpenAPI 3 document",
				Confidence:    "high",
				Status:        0,
				DiscoveredVia: []string{"explicit --openapi input"},
				Parameters:    parameters,
			})
		}
	}
	if len(routes) == 0 {
		return nil, errors.New("OpenAPI document has no supported operations")
	}
	return routes, nil
}

func (item openAPIPathItem) operation(method string) *openAPIOperation {
	switch method {
	case "get":
		return item.Get
	case "head":
		return item.Head
	case "options":
		return item.Options
	case "post":
		return item.Post
	case "put":
		return item.Put
	case "patch":
		return item.Patch
	case "delete":
		return item.Delete
	default:
		return nil
	}
}

func parameterNames(groups ...[]openAPIParameter) []string {
	values := []string{}
	for _, group := range groups {
		for _, parameter := range group {
			if parameter.Name != "" {
				values = appendUniqueStrings(values, parameter.Name)
			}
		}
	}
	sort.Strings(values)
	return values
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("supplied route map has trailing JSON content")
		}
		return fmt.Errorf("decode supplied route map trailer: %w", err)
	}
	return nil
}
