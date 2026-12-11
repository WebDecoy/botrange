package ocirun

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type ReferenceRuntime struct {
	Schema      string `json:"schema"`
	OCICommand  string `json:"oci_command"`
	Image       string `json:"image"`
	Container   string `json:"container"`
	Network     string `json:"network"`
	HostURL     string `json:"host_url"`
	InternalURL string `json:"internal_url"`
}

func StartReference(workspace, oci, image, listen, agentJWKSPath, agentURL string) (ReferenceRuntime, error) {
	if err := command(oci, "image", "inspect", image); err != nil {
		return ReferenceRuntime{}, fmt.Errorf("worker image %q is unavailable; build it before init: %w", image, err)
	}
	sum := sha256.Sum256([]byte(workspace))
	suffix := hex.EncodeToString(sum[:5])
	network := "botrange-target-" + suffix
	container := "botrange-reference-" + suffix
	_ = command(oci, "rm", "-f", container)
	_ = command(oci, "network", "rm", network)
	if err := command(oci, "network", "create", network); err != nil {
		return ReferenceRuntime{}, err
	}
	port := listen
	if index := strings.LastIndex(listen, ":"); index >= 0 {
		port = listen[index+1:]
	}
	args := []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "reference", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m", "--user", "65532:65532", "--env", "XDG_DATA_HOME=/tmp/caddy-data", "--env", "XDG_CONFIG_HOME=/tmp/caddy-config", "-p", "127.0.0.1:" + port + ":8080", image, "reference", "stack", "--listen", ":8080", "--backend-listen", "127.0.0.1:8083"}
	if agentJWKSPath != "" || agentURL != "" {
		if agentJWKSPath == "" || agentURL == "" {
			_ = command(oci, "network", "rm", network)
			return ReferenceRuntime{}, errors.New("reference agent identity requires both public JWKS and agent URL")
		}
		absoluteJWKS, err := filepath.Abs(agentJWKSPath)
		if err != nil {
			_ = command(oci, "network", "rm", network)
			return ReferenceRuntime{}, err
		}
		info, err := os.Stat(absoluteJWKS)
		if err != nil || !info.Mode().IsRegular() {
			_ = command(oci, "network", "rm", network)
			return ReferenceRuntime{}, errors.New("reference agent JWKS must be a regular readable file")
		}
		if info.Mode().Perm()&0o004 == 0 {
			_ = command(oci, "network", "rm", network)
			return ReferenceRuntime{}, errors.New("reference agent JWKS must be world-readable because the rootless fixture runs as an unmapped public-only UID")
		}
		insertAt := len(args) - 7
		agentArgs := []string{"--env", "BOTRANGE_AGENT_JWKS=/run/botrange-agent-jwks.json", "--env", "BOTRANGE_AGENT_URL=" + agentURL, "-v", absoluteJWKS + ":/run/botrange-agent-jwks.json:ro"}
		args = append(args[:insertAt], append(agentArgs, args[insertAt:]...)...)
	}
	if err := command(oci, args...); err != nil {
		_ = command(oci, "network", "rm", network)
		return ReferenceRuntime{}, err
	}
	runtime := ReferenceRuntime{Schema: "reference-runtime.v1", OCICommand: oci, Image: image, Container: container, Network: network, HostURL: "http://127.0.0.1:" + port, InternalURL: "http://reference:8080"}
	client := http.Client{Timeout: 300 * time.Millisecond}
	healthy := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		response, err := client.Get(runtime.HostURL + "/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				healthy = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !healthy {
		logs, _ := output(oci, "logs", container)
		_ = StopReference(runtime)
		return ReferenceRuntime{}, fmt.Errorf("reference target did not become healthy: %s", logs)
	}
	return runtime, nil
}

func StopReference(runtime ReferenceRuntime) error {
	var failures []error
	if safeName(runtime.Container) {
		if err := command(runtime.OCICommand, "rm", "-f", runtime.Container); err != nil {
			failures = append(failures, err)
		}
	} else {
		failures = append(failures, errors.New("unsafe reference container name"))
	}
	if safeName(runtime.Network) {
		if err := command(runtime.OCICommand, "network", "rm", runtime.Network); err != nil {
			failures = append(failures, err)
		}
	} else {
		failures = append(failures, errors.New("unsafe reference network name"))
	}
	return errors.Join(failures...)
}

func WriteRuntime(path string, runtime ReferenceRuntime) error {
	data, err := json.MarshalIndent(runtime, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}
func ReadRuntime(path string) (ReferenceRuntime, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ReferenceRuntime{}, err
	}
	var runtime ReferenceRuntime
	if err := json.Unmarshal(data, &runtime); err != nil {
		return runtime, err
	}
	if runtime.Schema != "reference-runtime.v1" {
		return runtime, errors.New("unsupported reference runtime state")
	}
	return runtime, nil
}

func validateReferenceRuntime(runtime ReferenceRuntime, oci string) error {
	if runtime.OCICommand != oci {
		return fmt.Errorf("local reference runtime uses %s but config selects %s; stop and reinitialize the workspace", runtime.OCICommand, oci)
	}
	return nil
}

func RuntimePath(workspace string) string { return filepath.Join(workspace, "reference-runtime.json") }
func command(name string, args ...string) error {
	value := exec.Command(name, args...)
	data, err := value.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(data)))
	}
	return nil
}
func output(name string, args ...string) (string, error) {
	value := exec.Command(name, args...)
	data, err := value.CombinedOutput()
	return string(data), err
}

func InspectImage(oci, image string) (string, error) {
	value, err := output(oci, "image", "inspect", "--format", "{{.Id}}", image)
	return strings.TrimSpace(value), err
}

func InspectRuntimeFacts(oci, image string) (workerOS, browserVersion, ociVersion string) {
	if value, err := output(oci, "run", "--rm", "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", "65532:65532", "--entrypoint", "/bin/sh", image, "-c", `. /etc/os-release; printf '%s' "$PRETTY_NAME"`); err == nil {
		workerOS = strings.TrimSpace(value)
	}
	if value, err := output(oci, "run", "--rm", "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", "65532:65532", "--entrypoint", "chromium", image, "--version"); err == nil {
		browserVersion = strings.TrimSpace(value)
	}
	if value, err := output(oci, "--version"); err == nil {
		ociVersion = strings.TrimSpace(value)
	}
	return
}

var safePattern = regexp.MustCompile(`^botrange-[a-z0-9-]+$`)

func safeName(value string) bool { return safePattern.MatchString(value) }
