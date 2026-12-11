package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/config"
)

func TestInitWritesSelectedOCIRuntimeWithoutStartingIt(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	command := newInit()
	command.SetArgs([]string{"--workspace", workspace, "--no-start", "--oci-command", "podman", "--image", "localhost/botrange:test"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(filepath.Join(workspace, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Isolation.OCICommand != "podman" {
		t.Fatalf("oci command = %q, want podman", cfg.Isolation.OCICommand)
	}
	if cfg.Isolation.Image != "localhost/botrange:test" {
		t.Fatalf("image = %q, want selected image", cfg.Isolation.Image)
	}
}

func TestInitRejectsUnsupportedRuntimeBeforeWritingWorkspace(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	command := newInit()
	command.SetArgs([]string{"--workspace", workspace, "--no-start", "--oci-command", "containerd"})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "must be docker or podman") {
		t.Fatalf("error = %v, want unsupported runtime rejection", err)
	}
	if _, statErr := os.Stat(workspace); !os.IsNotExist(statErr) {
		t.Fatalf("workspace was written before validation: %v", statErr)
	}
}

func TestInitRejectsMultilineImageBeforeWritingWorkspace(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	command := newInit()
	command.SetArgs([]string{"--workspace", workspace, "--no-start", "--image", "botrange:dev\noutput_dir: escape"})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "single-line OCI image reference") {
		t.Fatalf("error = %v, want image rejection", err)
	}
	if _, statErr := os.Stat(workspace); !os.IsNotExist(statErr) {
		t.Fatalf("workspace was written before validation: %v", statErr)
	}
}
