package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/ownerintegrations"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestOwnerIntegrationReport(t *testing.T) {
	cfg := "../../examples/owner-integrations/config.json"
	events := filepath.Join(t.TempDir(), "events.jsonl")
	log := `{"site":"another-deployment","request_id":"req-001","integration_id":"login","action":"block"}
{"site":"store-staging","request_id":"req-001","integration_id":"account-recovery","action":"challenge"}
{"site":"store-staging","request_id":"req-001","integration_id":"contact-form","action":"allow"}
{"site":"store-staging","request_id":"req-002","integration_id":"checkout","action":"monitor"}
{"site":"store-staging","request_id":"req-003","integration_id":"edge","action":"throttle"}
{"site":"store-staging","request_id":"req-004","integration_id":"login","action":"block"}
{"site":"store-staging","request_id":"req-005","action":"challenge"}
{"site":"store-staging","request_id":"req-006","integration_id":"retired","action":"challenge"}
`
	if err := os.WriteFile(events, []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := newRoot()
	cmd.SetArgs([]string{"integrations", "--config", cfg, "--events", events, "--json"})
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	reportFile := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(reportFile, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	const schema = "../../schemas/owner-integrations.v1.schema.json"
	for _, path := range []string{cfg, reportFile} {
		if err := schemaio.ValidateFile(schema, path); err != nil {
			t.Fatal(err)
		}
	}

	var r ownerintegrations.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	names := []string{"Arkose Labs", "Cloudflare Turnstile", "Vercel BotID", "Fastly Bot Management", "F5 Distributed Cloud Bot Defense", "", ""}
	if !r.LogSupplied || len(r.Configured) != 5 || len(r.Decisions) != len(names) {
		t.Fatalf("unexpected report: %+v", r)
	}
	for i, name := range names {
		if r.Decisions[i].Provider != name {
			t.Errorf("row %d: got %q, want %q", i, r.Decisions[i].Provider, name)
		}
	}
	if r.Decisions[0].RequestID != r.Decisions[1].RequestID || r.Decisions[0].Action != "challenge" || r.Decisions[1].Action != "allow" {
		t.Fatalf("lost distinct decisions on a layered request: %+v", r.Decisions[:2])
	}
}

func TestOwnerIntegrationMissingAndInvalidEvidence(t *testing.T) {
	cfg := "../../examples/owner-integrations/config.json"
	for _, tc := range []struct {
		name, log, want  string
		withLog, wantErr bool
	}{
		{"inventory only", "", "No enforcement log supplied", false, false},
		{"empty export", "", "No enforcement decisions recorded", true, false},
		{"unmapped request", `{"site":"store-staging","request_id":"req","action":"block"}`, "req  block  unattributed", true, false},
		{"missing request ID", `{"site":"store-staging","integration_id":"login","action":"block"}`, "", true, true},
		{"status instead of action", `{"site":"store-staging","request_id":"req","status":403}`, "", true, true},
		{"duplicate keys", `{"site":"store-staging","request_id":"req","action":"challenge","action":"allow"}`, "", true, true},
		{"broken trailing record", "{\"site\":\"store-staging\",\"request_id\":\"req\",\"action\":\"allow\"}\n{", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRoot()
			args := []string{"integrations", "--config", cfg}
			if tc.withLog {
				path := filepath.Join(t.TempDir(), "events.jsonl")
				if err := os.WriteFile(path, []byte(tc.log), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--events", path)
			}
			var out bytes.Buffer
			cmd.SetArgs(args)
			cmd.SetOut(&out)
			err := cmd.Execute()
			if (err != nil) != tc.wantErr || tc.wantErr && out.Len() != 0 || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("err=%v output=%q", err, out.String())
			}
		})
	}
}
