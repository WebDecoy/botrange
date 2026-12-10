package ocirun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type ContainmentResult struct {
	TargetTCPControl           bool   `json:"target_tcp_control"`
	TargetUDPControl           bool   `json:"target_udp_control"`
	WorkerTCPDenied            bool   `json:"worker_tcp_denied"`
	WorkerUDPDenied            bool   `json:"worker_udp_denied"`
	PIDLimitDenied             bool   `json:"pid_limit_denied"`
	MemoryLimitDenied          bool   `json:"memory_limit_denied"`
	BrowserDecompressionDenied bool   `json:"browser_decompression_denied"`
	TargetAddress              string `json:"target_address"`
	UDPAddress                 string `json:"udp_address"`
}

func ValidateLocalContainment(ctx context.Context, runtime ReferenceRuntime, timeout time.Duration) (result ContainmentResult, err error) {
	if runtime.Schema != "reference-runtime.v1" || !safeName(runtime.Container) || !safeName(runtime.Network) {
		return result, fmt.Errorf("invalid local reference runtime state")
	}
	if runtime.OCICommand == "" || runtime.Image == "" {
		return result, fmt.Errorf("local reference runtime is incomplete")
	}
	suffixBytes := make([]byte, 5)
	if _, err := rand.Read(suffixBytes); err != nil {
		return result, err
	}
	suffix := hex.EncodeToString(suffixBytes)
	workerNetwork := "botrange-containment-workers-" + suffix
	udpContainer := "botrange-containment-udp-" + suffix
	controlTCP := "botrange-containment-control-tcp-" + suffix
	controlUDP := "botrange-containment-control-udp-" + suffix
	deniedTCP := "botrange-containment-denied-tcp-" + suffix
	deniedUDP := "botrange-containment-denied-udp-" + suffix
	pidProbe := "botrange-containment-pids-" + suffix
	memoryProbe := "botrange-containment-memory-" + suffix
	browserProbe := "botrange-containment-browser-" + suffix
	cleanupNames := []string{controlTCP, controlUDP, deniedTCP, deniedUDP, udpContainer, pidProbe, memoryProbe, browserProbe}
	defer func() {
		for _, name := range cleanupNames {
			_ = command(runtime.OCICommand, "rm", "-f", name)
		}
		_ = command(runtime.OCICommand, "network", "rm", workerNetwork)
	}()
	running, inspectErr := output(runtime.OCICommand, "inspect", "-f", "{{.State.Running}}", runtime.Container)
	if inspectErr != nil || strings.TrimSpace(running) != "true" {
		return result, fmt.Errorf("reference container is not running")
	}
	if err := commandContext(ctx, runtime.OCICommand, "network", "create", "--internal", workerNetwork); err != nil {
		return result, err
	}
	fixtureArgs := []string{"run", "-d", "--name", udpContainer, "--network", runtime.Network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.25", "--user", "65532:65532", runtime.Image, "internal", "udp-fixture", "--listen", "0.0.0.0:8082"}
	if err := commandContext(ctx, runtime.OCICommand, fixtureArgs...); err != nil {
		return result, err
	}
	targetIP, err := inspectNetworkIP(runtime.OCICommand, runtime.Container, runtime.Network)
	if err != nil {
		return result, fmt.Errorf("inspect local TCP fixture address: %w", err)
	}
	if targetIP == "" {
		return result, fmt.Errorf("inspect local TCP fixture address: empty address")
	}
	udpIP, err := inspectNetworkIP(runtime.OCICommand, udpContainer, runtime.Network)
	if err != nil {
		return result, fmt.Errorf("inspect local UDP fixture address: %w", err)
	}
	if udpIP == "" {
		return result, fmt.Errorf("inspect local UDP fixture address: empty address")
	}
	result.TargetAddress = targetIP + ":8080"
	result.UDPAddress = udpIP + ":8082"
	probe := func(name, network, address, attachedNetwork, expect string) error {
		args := []string{"run", "--rm", "--name", name, "--network", attachedNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.25", "--user", "65532:65532", runtime.Image, "internal", "containment-probe", "--network", network, "--address", address, "--expect", expect, "--timeout", timeout.String()}
		return commandContext(ctx, runtime.OCICommand, args...)
	}
	if err := probe(controlTCP, "tcp", result.TargetAddress, runtime.Network, "reachable"); err != nil {
		return result, err
	}
	result.TargetTCPControl = true
	if err := probe(controlUDP, "udp", result.UDPAddress, runtime.Network, "reachable"); err != nil {
		return result, err
	}
	result.TargetUDPControl = true
	if err := probe(deniedTCP, "tcp", result.TargetAddress, workerNetwork, "denied"); err != nil {
		return result, err
	}
	result.WorkerTCPDenied = true
	if err := probe(deniedUDP, "udp", result.UDPAddress, workerNetwork, "denied"); err != nil {
		return result, err
	}
	result.WorkerUDPDenied = true
	browserArgs := []string{"run", "--rm", "--name", browserProbe, "--network", runtime.Network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1", "--tmpfs", "/tmp:rw,nosuid,size=128m", "--tmpfs", "/tmp/.X11-unix:rw,nosuid,size=1m,mode=1777,uid=0,gid=0", "--user", "65532:65532", "-e", "HOME=/tmp", runtime.Image, "internal", "browser-decompression-probe"}
	if err := commandContext(ctx, runtime.OCICommand, browserArgs...); err != nil {
		return result, fmt.Errorf("browser decompression containment failed: %w", err)
	}
	result.BrowserDecompressionDenied = true
	pidArgs := []string{"run", "--name", pidProbe, "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--memory-swap=64m", "--cpus=0.25", "--user", "65532:65532", runtime.Image, "internal", "resource-probe", "--mode", "pids", "--count", "64"}
	if err := commandContext(ctx, runtime.OCICommand, pidArgs...); err != nil {
		return result, fmt.Errorf("PID resource containment failed: %w", err)
	}
	result.PIDLimitDenied = true
	memoryArgs := []string{"run", "--name", memoryProbe, "--network", "none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--memory-swap=64m", "--cpus=0.25", "--user", "65532:65532", runtime.Image, "internal", "resource-probe", "--mode", "memory", "--bytes", "134217728"}
	if err := commandContext(ctx, runtime.OCICommand, memoryArgs...); err == nil {
		return result, errors.New("memory resource containment failed: oversized allocation process was not terminated")
	}
	oomKilled, inspectErr := output(runtime.OCICommand, "inspect", "-f", "{{.State.OOMKilled}}", memoryProbe)
	if inspectErr != nil || strings.TrimSpace(oomKilled) != "true" {
		return result, fmt.Errorf("memory resource containment failed: OOMKilled=%q inspect_error=%v", strings.TrimSpace(oomKilled), inspectErr)
	}
	result.MemoryLimitDenied = true
	return result, nil
}

func commandContext(ctx context.Context, name string, args ...string) error {
	value := exec.CommandContext(ctx, name, args...)
	data, err := value.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, string(data))
	}
	return nil
}
