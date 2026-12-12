package assessment

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
)

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func WriteBundle(outputDir string, report Report) (string, string, error) {
	if err := Validate(report); err != nil {
		return "", "", err
	}
	jsonPath, htmlPath := filepath.Join(outputDir, "assessment.json"), filepath.Join(outputDir, "index.html")
	for _, path := range []string{jsonPath, htmlPath} {
		if _, err := os.Lstat(path); err == nil {
			return "", "", fmt.Errorf("refusing to overwrite %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
	}
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return "", "", err
	}
	if err := os.Mkdir(filepath.Join(outputDir, "evidence"), 0o750); err != nil {
		return "", "", err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := writeNew(jsonPath, append(data, '\n'), 0o640); err != nil {
		return "", "", err
	}
	for _, evidence := range report.Evidence {
		observations := []string{}
		for _, item := range report.Observations {
			if contains(item.EvidenceRefs, evidence.ID) {
				observations = append(observations, item.ID)
			}
		}
		for _, pair := range report.MatchedControls {
			if contains(pair.EvidenceRefs, evidence.ID) {
				observations = append(observations, pair.ReferenceID)
			}
		}
		summary := struct {
			Schema          string   `json:"schema"`
			ID              string   `json:"id"`
			Kind            string   `json:"kind"`
			SourceID        string   `json:"source_id"`
			SourceSHA256    string   `json:"source_sha256,omitempty"`
			Integrity       string   `json:"integrity"`
			ObservationRefs []string `json:"observation_refs"`
		}{Schema: "assessment-evidence-summary.v1", ID: evidence.ID, Kind: evidence.Kind, SourceID: evidence.SourceID, SourceSHA256: evidence.SourceSHA256, Integrity: evidence.Integrity, ObservationRefs: uniqueSorted(observations)}
		encoded, _ := json.MarshalIndent(summary, "", "  ")
		if err := writeNew(filepath.Join(outputDir, filepath.FromSlash(evidence.BundlePath)), append(encoded, '\n'), 0o640); err != nil {
			return "", "", err
		}
	}
	html, err := renderHTML(report)
	if err != nil {
		return "", "", err
	}
	if err := writeNew(htmlPath, html, 0o640); err != nil {
		return "", "", err
	}
	return jsonPath, htmlPath, nil
}

//go:embed report.html
var reportPage string

//go:embed report.css
var reportCSS string

//go:embed webdecoy.png
var reportLogo []byte

func targetName(inputs []InputProvenance) string {
	var fallback string
	for _, input := range inputs {
		if input.Origin == "" || input.Role == "synthetic_control" {
			continue
		}
		host := strings.TrimPrefix(strings.TrimPrefix(input.Origin, "https://"), "http://")
		if input.Role == "investigation" {
			return host
		}
		if fallback == "" {
			fallback = host
		}
	}
	return fallback
}

func renderHTML(report Report) ([]byte, error) {
	// The only trusted image is a PNG linked into the executable. All report
	// values, including model suggestions, pass through contextual escaping.
	logo := template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(reportLogo))
	functions := template.FuncMap{
		"logo":   func() template.URL { return logo },
		"target": targetName,
		"label":  func(s string) string { return strings.ReplaceAll(s, "_", " ") },
		"utc":    func() string { return report.GeneratedAt.UTC().Format("02 Jan 2006 · 15:04 UTC") },
	}
	tmpl, err := template.New("assessment").Funcs(functions).Parse(reportPage)
	if err != nil {
		return nil, err
	}
	if _, err = tmpl.New("theme").Parse(reportCSS); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, report); err != nil {
		return nil, err
	}
	// A self-contained report must not accidentally gain remote resources.
	text := output.String()
	for _, forbidden := range []string{"<script", "href=\"http://", "href=\"https://", "src=\"http://", "src=\"https://", "url("} {
		if strings.Contains(strings.ToLower(text), forbidden) {
			return nil, fmt.Errorf("offline HTML contains forbidden remote or active content %q", forbidden)
		}
	}
	return output.Bytes(), nil
}
