package cli

import (
	"io"
	"strings"
	"testing"
)

func TestHealthRejectsReportFlags(t *testing.T) {
	for _, flag := range []string{"--report", "--history-root", "--trusted-public-key"} {
		cmd := newUI()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--health", flag, "unused"})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "health") || !strings.Contains(err.Error(), flag[2:]) {
			t.Errorf("incompatible %s: %v", flag, err)
		}
	}
}
