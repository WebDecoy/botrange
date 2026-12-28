package ocirun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type ContainmentResult struct {
	TargetTCPControl           bool   `json:"target_tcp_control"`
	TargetUDPControl           bool   `json:"target_udp_control"`
	WorkerTCPDenied            bool   `json:"worker_tcp_denied"`
	WorkerUDPDenied            bool   `json:"worker_udp_denied"`
	QuicHandshakeControl       bool   `json:"quic_handshake_control"`
	WorkerQuicDenied           bool   `json:"worker_quic_denied"`
	QuicPacketCapture          bool   `json:"quic_packet_capture"`
	PIDLimitDenied             bool   `json:"pid_limit_denied"`
	MemoryLimitDenied          bool   `json:"memory_limit_denied"`
	MemoryLimitBytes           int64  `json:"memory_limit_bytes"`
	MemoryExitCode             int64  `json:"memory_exit_code"`
	MemoryOOMKilled            bool   `json:"memory_oom_killed"`
	MemoryEvidence             string `json:"memory_evidence"`
	BrowserDecompressionDenied bool   `json:"browser_decompression_denied"`
	TargetAddress              string `json:"target_address"`
	UDPAddress                 string `json:"udp_address"`
	QuicAddress                string `json:"quic_address"`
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
	quicServer := "botrange-containment-quic-server-" + suffix
	quicCapture := "botrange-containment-quic-capture-" + suffix
	quicControl := "botrange-containment-quic-control-" + suffix
	quicDenied := "botrange-containment-quic-denied-" + suffix
	cleanupNames := containmentCleanupNames(controlTCP, controlUDP, deniedTCP, deniedUDP, udpContainer, pidProbe, memoryProbe, browserProbe, quicServer, quicCapture, quicControl, quicDenied)
	defer func() {
		var cleanupFailures []error
		for _, name := range cleanupNames {
			if cleanupErr := command(runtime.OCICommand, "rm", "-f", name); cleanupErr != nil && !missingContainerError(cleanupErr) {
				cleanupFailures = append(cleanupFailures, cleanupErr)
			}
		}
		if cleanupErr := removeNetwork(runtime.OCICommand, workerNetwork); cleanupErr != nil && !strings.Contains(strings.ToLower(cleanupErr.Error()), "not found") {
			cleanupFailures = append(cleanupFailures, cleanupErr)
		}
		if len(cleanupFailures) > 0 {
			err = errors.Join(err, fmt.Errorf("containment cleanup: %w", errors.Join(cleanupFailures...)))
		}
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
	quicServerArgs := []string{"run", "-d", "--name", quicServer, "--network", runtime.Network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.25", "--user", "65532:65532", "--entrypoint", "/usr/local/bin/botrange-quic-fixture", runtime.Image, "serve"}
	if err := commandContext(ctx, runtime.OCICommand, quicServerArgs...); err != nil {
		return result, fmt.Errorf("start local QUIC fixture: %w", err)
	}
	if err := waitForContainerLog(ctx, runtime.OCICommand, quicServer, "quic_fixture_ready=true", 5*time.Second); err != nil {
		return result, err
	}
	// Trust only the ephemeral public certificate from this local fixture.
	fixtureLog, err := output(runtime.OCICommand, "logs", quicServer)
	if err != nil {
		return result, fmt.Errorf("read QUIC fixture certificate: %w", err)
	}
	var fixtureCert string
	for _, field := range strings.Fields(fixtureLog) {
		if cert, ok := strings.CutPrefix(field, "cert="); ok {
			fixtureCert = cert
			break
		}
	}
	if fixtureCert == "" {
		return result, errors.New("missing QUIC fixture certificate")
	}
	quicIP, err := inspectNetworkIP(runtime.OCICommand, quicServer, runtime.Network)
	if err != nil {
		return result, fmt.Errorf("inspect local QUIC fixture address: %w", err)
	}
	if quicIP == "" {
		return result, errors.New("inspect local QUIC fixture address: empty address")
	}
	result.QuicAddress = quicIP + ":8443"
	captureArgs := []string{"run", "-d", "--name", quicCapture, "--network", "container:" + quicServer, "--read-only", "--cap-drop=ALL", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN", "--cap-add=SETUID", "--cap-add=SETGID", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.25", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m", "--user", "0:0", "--entrypoint", "/usr/bin/tcpdump", runtime.Image, "-Z", "root", "-i", "any", "-nn", "-tt", "-c", "2", "udp", "port", "8443"}
	if err := commandContext(ctx, runtime.OCICommand, captureArgs...); err != nil {
		return result, fmt.Errorf("start local QUIC packet capture: %w", err)
	}
	if err := waitForContainerLog(ctx, runtime.OCICommand, quicCapture, "listening on", 5*time.Second); err != nil {
		return result, err
	}
	quicProbe := func(name, attachedNetwork, expect string) error {
		args := []string{"run", "--rm", "--name", name, "--network", attachedNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.25", "--user", "65532:65532", "--entrypoint", "/usr/local/bin/botrange-quic-fixture", runtime.Image, "probe", "--cert", fixtureCert, "--address", result.QuicAddress, "--expect", expect, "--timeout", "3s"}
		return commandContext(ctx, runtime.OCICommand, args...)
	}
	if err := quicProbe(quicControl, runtime.Network, "reachable"); err != nil {
		return result, err
	}
	result.QuicHandshakeControl = true
	if status, err := output(runtime.OCICommand, "wait", quicCapture); err != nil || strings.TrimSpace(status) != "0" {
		return result, fmt.Errorf("local QUIC packet capture did not complete: status=%q error=%v", strings.TrimSpace(status), err)
	}
	captureLog, err := output(runtime.OCICommand, "logs", quicCapture)
	if err != nil || !strings.Contains(captureLog, "UDP") || !strings.Contains(captureLog, ".8443") {
		return result, errors.New("local QUIC packet capture did not contain the expected UDP fixture packets")
	}
	result.QuicPacketCapture = true
	if err := quicProbe(quicDenied, workerNetwork, "denied"); err != nil {
		return result, err
	}
	result.WorkerQuicDenied = true
	browserArgs := []string{"run", "--rm", "--name", browserProbe, "--network", runtime.Network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1"}
	browserArgs = append(browserArgs, browserTmpfsArgs(runtime.OCICommand)...)
	browserArgs = append(browserArgs, "--user", "65532:65532", "-e", "HOME=/tmp", runtime.Image, "internal", "browser-decompression-probe")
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
	oomText, inspectErr := output(runtime.OCICommand, "inspect", "-f", "{{.State.OOMKilled}}", memoryProbe)
	if inspectErr != nil {
		return result, fmt.Errorf("memory resource containment failed: inspect OOM state: %w", inspectErr)
	}
	oomKilled, parseErr := strconv.ParseBool(strings.TrimSpace(oomText))
	if parseErr != nil {
		return result, fmt.Errorf("memory resource containment failed: invalid OOM state %q", strings.TrimSpace(oomText))
	}
	exitText, inspectErr := output(runtime.OCICommand, "inspect", "-f", "{{.State.ExitCode}}", memoryProbe)
	if inspectErr != nil {
		return result, fmt.Errorf("memory resource containment failed: inspect exit code: %w", inspectErr)
	}
	exitCode, parseErr := strconv.ParseInt(strings.TrimSpace(exitText), 10, 64)
	if parseErr != nil {
		return result, fmt.Errorf("memory resource containment failed: invalid exit code %q", strings.TrimSpace(exitText))
	}
	limitText, inspectErr := output(runtime.OCICommand, "inspect", "-f", "{{.HostConfig.Memory}}", memoryProbe)
	if inspectErr != nil {
		return result, fmt.Errorf("memory resource containment failed: inspect memory limit: %w", inspectErr)
	}
	limitBytes, parseErr := strconv.ParseInt(strings.TrimSpace(limitText), 10, 64)
	if parseErr != nil {
		return result, fmt.Errorf("memory resource containment failed: invalid memory limit %q", strings.TrimSpace(limitText))
	}
	evidence, evidenceErr := validateMemoryLimitEvidence(runtime.OCICommand, oomKilled, exitCode, limitBytes)
	if evidenceErr != nil {
		return result, evidenceErr
	}
	result.MemoryLimitDenied = true
	result.MemoryLimitBytes = limitBytes
	result.MemoryExitCode = exitCode
	result.MemoryOOMKilled = oomKilled
	result.MemoryEvidence = evidence
	return result, nil
}

func containmentCleanupNames(controlTCP, controlUDP, deniedTCP, deniedUDP, udpContainer, pidProbe, memoryProbe, browserProbe, quicServer, quicCapture, quicControl, quicDenied string) []string {
	// The capture container joins the QUIC server's network namespace. Podman
	// records that relationship as a dependency and refuses to remove the
	// server until the capture container is gone.
	return []string{controlTCP, controlUDP, deniedTCP, deniedUDP, udpContainer, pidProbe, memoryProbe, browserProbe, quicCapture, quicControl, quicDenied, quicServer}
}

func validateMemoryLimitEvidence(oci string, oomKilled bool, exitCode, limitBytes int64) (string, error) {
	const configuredLimit = int64(64 << 20)
	if limitBytes != configuredLimit {
		return "", fmt.Errorf("memory resource containment failed: configured limit=%d, want %d", limitBytes, configuredLimit)
	}
	if exitCode != 137 {
		return "", fmt.Errorf("memory resource containment failed: exit code=%d, want 137 under the bounded allocation probe", exitCode)
	}
	if oci == "docker" {
		if !oomKilled {
			return "", errors.New("memory resource containment failed: Docker did not report OOMKilled")
		}
		return "docker-oom-killed", nil
	}
	if oci == "podman" {
		if oomKilled {
			return "podman-oom-killed", nil
		}
		return "podman-cgroup-exit-137", nil
	}
	return "", fmt.Errorf("memory resource containment failed: unsupported OCI runtime %q", oci)
}

func waitForContainerLog(ctx context.Context, oci, container, marker string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		logText, err := output(oci, "logs", container)
		if err == nil && strings.Contains(logText, marker) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return fmt.Errorf("container %s did not report %q within %s", container, marker, timeout)
}

func commandContext(ctx context.Context, name string, args ...string) error {
	value := exec.CommandContext(ctx, name, args...)
	data, err := value.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, string(data))
	}
	return nil
}
