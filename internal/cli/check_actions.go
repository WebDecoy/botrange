package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/assessment"
)

type checkActions struct {
	Origin  string                    `json:"origin"`
	Results []assessment.ActionResult `json:"results"`
}

func (a checkActions) prevented(workflow string) bool {
	found := false
	for _, result := range a.Results {
		if result.Workflow == workflow {
			if result.Outcome != "prevented" {
				return false
			}
			found = true
		}
	}
	return found
}

type actionOutput struct {
	data     bytes.Buffer
	overflow bool
}

func (out *actionOutput) Write(data []byte) (int, error) {
	if out.data.Len()+len(data) > 1<<20 {
		out.overflow = true
		return 0, errors.New("action output exceeds 1 MiB")
	}
	return out.data.Write(data)
}

func actionOrigin(target *url.URL) string {
	host := strings.ToLower(target.Host)
	if target.Scheme == "https" && target.Port() == "443" || target.Scheme == "http" && target.Port() == "80" {
		host = strings.TrimSuffix(host, ":"+target.Port())
	}
	return target.Scheme + "://" + host
}

// Run only the executable explicitly selected by the operator. Never pass a
// page, redirect, query string or discovered URL to a test runner.
func runCheckActions(parent context.Context, runner, origin string) (*checkActions, error) {
	path, err := filepath.Abs(runner)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "BOTRANGE_CHECK_ORIGIN="+origin)
	var out actionOutput
	cmd.Stdout = &out
	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("action runner: %w", ctx.Err())
	case out.overflow:
		return nil, errors.New("action output exceeds 1 MiB")
	case err != nil:
		return nil, fmt.Errorf("action runner failed: %w", err)
	}
	results, err := assessment.ActionResults(out.data.Bytes(), origin)
	if err != nil {
		return nil, err
	}
	return &checkActions{Origin: origin, Results: results}, nil
}
