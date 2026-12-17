package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestCoverageHistoryCLI(t *testing.T) {
	schema, err := filepath.Abs("../../schemas/coverage-history.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	run := func(want int, args ...string) string {
		t.Helper()
		cmd := newRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		var exit *ExitError
		code := 0
		if errors.As(err, &exit) {
			code = exit.Code
		} else if err != nil {
			code = 1
		}
		if code != want {
			t.Fatalf("%v exit=%d expected=%d: %v\n%s", args, code, want, err, out.String())
		}
		return out.String()
	}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	policy := func(a, b string) {
		write("policy", `{"schema":"coverage-policy.v1","suite":"demo","cases":[`+a+","+b+`]}`)
	}
	first := `{"id":"private-case","purpose":"monitor","identity":"declared","expect":"served"}`
	second := strings.Replace(first, "private-case", "second", 1)
	policy(first, second)
	evidence := func(status string) {
		s := `{"id":"second","purpose":"monitor","identity":"declared","outcome":"served"}`
		if status != "" {
			s += `,{"id":"private-case","purpose":"monitor","identity":"declared","outcome":"` + status + `"}`
		}
		write("observations", `{"schema":"coverage-observations.v1","source":"owner","suite":"demo","observations":[`+s+`]}`)
	}
	evidence("served")
	run(0, "coverage", "policy", "observations")
	if _, err := os.Stat(defaultHistoryDir); !os.IsNotExist(err) {
		t.Fatal("unexpected automatic recording")
	}
	run(1, "history")
	run(1, "coverage", "policy", "observations", "--record", "../invalid")
	run(1, "coverage", "policy", "observations", "--history-dir", "other")
	run(0, "coverage", "policy", "observations", "--record", "rev-1")
	run(2, "history", "--fail-on-regression")
	policy(second, first)
	evidence("blocked")
	run(2, "coverage", "policy", "observations", "--record", "rev-2", "--strict")
	run(2, "history", "--fail-on-regression")
	evidence("")
	run(0, "coverage", "policy", "observations", "--record", "rev-3")
	run(2, "history", "--fail-on-regression")
	evidence("served")
	run(0, "coverage", "policy", "observations", "--record", "rev-4")
	data := run(0, "history", "--json", "--fail-on-regression")
	write("history.json", data)
	if err := schemaio.ValidateFile(schema, "history.json"); err != nil {
		t.Fatal(err)
	}
	var h coverage.History
	if err := json.Unmarshal([]byte(data), &h); err != nil {
		t.Fatal(err)
	}
	if len(h.Runs) != 4 || h.Runs[1].Changes == nil || h.Runs[1].Changes.Regressions != 1 || h.Runs[2].Unresolved != 1 || h.Runs[3].Changes.Recoveries != 1 {
		t.Fatal(data)
	}
	for _, r := range h.Runs {
		raw, err := os.ReadFile(filepath.Join(defaultHistoryDir, r.File))
		if err != nil || strings.Contains(string(raw)+data, "private-case") {
			t.Fatal("snapshot should store only statuses and metadata", err)
		}
	}
	policy(first, strings.Replace(second, "served", "blocked", 1))
	run(0, "coverage", "policy", "observations", "--record", "rev-5")
	if text := run(2, "history", "--fail-on-regression"); !strings.Contains(text, "policy changed") {
		t.Fatal(text)
	}
	run(1, "history", "--ui", "--json")
}
