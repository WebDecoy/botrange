package exporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

const automatedThreatsURL = "https://owasp.org/www-project-automated-threats-to-web-applications/"

type SARIF struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion"`
	InformationURI  string      `json:"informationUri"`
	Rules           []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID               string      `json:"id"`
	ShortDescription SARIFText   `json:"shortDescription"`
	HelpURI          string      `json:"helpUri"`
	Properties       interface{} `json:"properties"`
}

type SARIFText struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFText         `json:"message"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	LogicalLocations    []LogicalLocation `json:"logicalLocations"`
	Properties          SARIFProperties   `json:"properties"`
}

type LogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type SARIFProperties struct {
	OAT          []string `json:"oat"`
	CellID       string   `json:"cell_id"`
	VerdictState string   `json:"verdict_state"`
	Evidence     []string `json:"evidence"`
	Remediation  string   `json:"remediation"`
}

type ZAP struct {
	Version   string    `json:"@version"`
	Generated string    `json:"@generated"`
	Site      []ZAPSite `json:"site"`
}

type ZAPSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   string     `json:"@port"`
	SSL    string     `json:"@ssl"`
	Alerts []ZAPAlert `json:"alerts"`
}

type ZAPAlert struct {
	PluginID    string        `json:"pluginid"`
	AlertRef    string        `json:"alertRef"`
	Alert       string        `json:"alert"`
	Name        string        `json:"name"`
	RiskCode    string        `json:"riskcode"`
	Confidence  string        `json:"confidence"`
	RiskDesc    string        `json:"riskdesc"`
	Description string        `json:"desc"`
	Instances   []ZAPInstance `json:"instances"`
	Count       string        `json:"count"`
	Solution    string        `json:"solution"`
	Reference   string        `json:"reference"`
	CWEID       string        `json:"cweid"`
	WASCID      string        `json:"wascid"`
	SourceID    string        `json:"sourceid"`
}

type ZAPInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Attack   string `json:"attack"`
	Evidence string `json:"evidence"`
}

func ReadReport(path string) (scoring.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return scoring.Report{}, err
	}
	var report scoring.Report
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return report, err
	}
	if report.Schema != model.ReportSchema {
		return report, errors.New("unsupported report schema")
	}
	return report, nil
}

func BuildSARIF(report scoring.Report, version string) SARIF {
	rules := map[string]SARIFRule{}
	results := make([]SARIFResult, 0, len(report.Findings))
	for _, finding := range report.Findings {
		ruleID := "BOTRANGE/" + finding.ScenarioID
		rules[ruleID] = SARIFRule{ID: ruleID, ShortDescription: SARIFText{Text: "Bot defense measurement finding for " + finding.ScenarioID}, HelpURI: remediationURL(finding), Properties: map[string]any{"tags": append([]string{"security", "bot-defense"}, finding.OAT...)}}
		results = append(results, SARIFResult{RuleID: ruleID, Level: sarifLevel(finding.Severity), Message: SARIFText{Text: finding.Summary}, PartialFingerprints: map[string]string{"botrange/v1": finding.Fingerprint}, LogicalLocations: []LogicalLocation{{Name: finding.RouteSelector, FullyQualifiedName: finding.ScenarioID + "/" + finding.RouteSelector, Kind: "route-selector"}}, Properties: SARIFProperties{OAT: finding.OAT, CellID: finding.CellID, VerdictState: finding.Verdict.State, Evidence: evidenceRefs(finding), Remediation: remediationText(finding)}})
	}
	ruleList := make([]SARIFRule, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })
	return SARIF{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []SARIFRun{{Tool: SARIFTool{Driver: SARIFDriver{Name: "BotRange", SemanticVersion: version, InformationURI: "https://github.com/webdecoy/botrange", Rules: ruleList}}, Results: results}}}
}

func BuildZAP(report scoring.Report) ZAP {
	alerts := make([]ZAPAlert, 0, len(report.Findings))
	for _, finding := range report.Findings {
		risk, desc := zapRisk(finding.Severity)
		alerts = append(alerts, ZAPAlert{PluginID: "900" + shortNumeric(finding.Fingerprint), AlertRef: "BOTRANGE-" + shortFingerprint(finding.Fingerprint), Alert: finding.Summary, Name: "BotRange: " + finding.ScenarioID, RiskCode: risk, Confidence: "2", RiskDesc: desc, Description: finding.Summary + ". This alert represents an observed BotRange detector finding, not a vulnerability scan result.", Instances: []ZAPInstance{{URI: "botrange://route-selector/" + url.PathEscape(finding.RouteSelector), Method: "N/A", Param: finding.RouteSelector, Attack: strings.Join(finding.OAT, ","), Evidence: strings.Join(evidenceRefs(finding), "; ")}}, Count: "1", Solution: remediationText(finding), Reference: remediationURL(finding) + "\n" + automatedThreatsURL, CWEID: "0", WASCID: "0", SourceID: "0"})
	}
	return ZAP{Version: "2.15.0", Generated: report.GeneratedAt.UTC().Format(time.RFC3339), Site: []ZAPSite{{Name: "BotRange run " + report.RunID, Host: "local-report", Port: "0", SSL: "false", Alerts: alerts}}}
}

func Write(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o640)
}

func evidenceRefs(finding scoring.Finding) []string {
	values := make([]string, 0, len(finding.Evidence))
	for _, item := range finding.Evidence {
		values = append(values, fmt.Sprintf("%s sha256:%s", item.Kind, item.SHA256))
	}
	if len(values) == 0 {
		return []string{"No shareable evidence reference was present in report.v1."}
	}
	return values
}

func remediationURL(finding scoring.Finding) string {
	for _, oat := range finding.OAT {
		if oat == "OAT-008" {
			return "https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html"
		}
	}
	return automatedThreatsURL
}

func remediationText(finding scoring.Finding) string {
	return "Review detector classification and mitigation for route selector " + finding.RouteSelector + ". Validate the change against legitimate baseline strata and the linked OWASP anti-automation guidance."
}

func sarifLevel(severity string) string {
	switch severity {
	case "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func zapRisk(severity string) (string, string) {
	switch severity {
	case "high":
		return "3", "High (Medium)"
	case "medium":
		return "2", "Medium (Medium)"
	default:
		return "1", "Low (Medium)"
	}
}

func shortNumeric(fingerprint string) string {
	var builder strings.Builder
	for _, r := range fingerprint {
		if r >= '0' && r <= '9' {
			builder.WriteRune(r)
		}
		if builder.Len() == 5 {
			break
		}
	}
	for builder.Len() < 5 {
		builder.WriteByte('0')
	}
	return builder.String()
}

func shortFingerprint(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}
