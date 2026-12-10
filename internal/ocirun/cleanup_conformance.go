package ocirun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const CleanupConformanceSchema = "cleanup-conformance.v1"

type CleanupConformanceResult struct {
	Schema                    string `json:"schema"`
	OCICommand                string `json:"oci_command"`
	FirstFailureObserved      bool   `json:"first_failure_observed"`
	LaterTargetNetworkRemoved bool   `json:"later_target_network_removed"`
	ScopedCleanupComplete     bool   `json:"scoped_cleanup_complete"`
	Failure                   string `json:"failure"`
}

// ValidateCleanupContinuation creates only uniquely named, internal probe
// resources. An attached blocker makes removal of the first network fail in
// the OCI runtime. The regular cleanup routine must still remove the second
// network before the probe performs its own scoped fallback cleanup.
func ValidateCleanupContinuation(ctx context.Context, oci, image string) (result CleanupConformanceResult, resultErr error) {
	result = CleanupConformanceResult{Schema: CleanupConformanceSchema, OCICommand: oci}
	if oci == "" || image == "" {
		return result, errors.New("OCI command and image are required")
	}
	if err := commandContext(ctx, oci, "image", "inspect", image); err != nil {
		return result, fmt.Errorf("inspect cleanup probe image: %w", err)
	}
	suffix := cleanupProbeSuffix()
	workerNetwork := "botrange-workers-cleanup-" + suffix
	targetNetwork := "botrange-target-cleanup-" + suffix
	blocker := "botrange-cell-cleanup-" + suffix
	if !safeName(workerNetwork) || !safeName(targetNetwork) || !safeName(blocker) {
		return result, errors.New("generated unsafe cleanup probe resource name")
	}

	defer func() {
		var fallback []error
		if err := command(oci, "rm", "-f", blocker); err != nil && !strings.Contains(err.Error(), "No such container") {
			fallback = append(fallback, err)
		}
		for _, network := range []string{workerNetwork, targetNetwork} {
			if err := command(oci, "network", "rm", network); err != nil && !strings.Contains(err.Error(), "not found") {
				fallback = append(fallback, err)
			}
		}
		if command(oci, "container", "inspect", blocker) == nil || command(oci, "network", "inspect", workerNetwork) == nil || command(oci, "network", "inspect", targetNetwork) == nil {
			fallback = append(fallback, errors.New("scoped cleanup probe resources remain"))
		}
		result.ScopedCleanupComplete = len(fallback) == 0
		if len(fallback) > 0 {
			resultErr = errors.Join(resultErr, fmt.Errorf("cleanup probe fallback: %w", errors.Join(fallback...)))
		}
	}()

	if err := commandContext(ctx, oci, "network", "create", "--internal", workerNetwork); err != nil {
		return result, err
	}
	if err := commandContext(ctx, oci, "network", "create", "--internal", targetNetwork); err != nil {
		return result, err
	}
	if err := commandContext(ctx, oci, cleanupBlockerArgs(blocker, workerNetwork, image)...); err != nil {
		return result, fmt.Errorf("start cleanup probe blocker: %w", err)
	}

	cleanupErr := cleanupRun(oci, nil, "", workerNetwork, targetNetwork)
	if cleanupErr == nil {
		return result, errors.New("OCI runtime unexpectedly removed a network with an attached endpoint")
	}
	result.FirstFailureObserved = true
	result.Failure = cleanupErr.Error()
	if err := command(oci, "network", "inspect", targetNetwork); err == nil {
		return result, errors.New("cleanup stopped after the first network-removal failure")
	}
	result.LaterTargetNetworkRemoved = true
	return result, nil
}

func cleanupProbeSuffix() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d", os.Getpid(), time.Now().UnixNano())))
	return hex.EncodeToString(sum[:6])
}

func cleanupBlockerArgs(container, network, image string) []string {
	return []string{"run", "-d", "--name", container, "--network", network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=16", "--memory=32m", "--cpus=0.1", "--user", "65532:65532", "--entrypoint", "/bin/sleep", image, "120"}
}
