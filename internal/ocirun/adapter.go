package ocirun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webdecoy/botrange/internal/adapter"
)

const (
	adapterPort = "8082"
)

func ProbeExternalAdapter(ctx context.Context, oci, workerImage, image string) (declaration adapter.Declaration, imageDigest string, err error) {
	if strings.TrimSpace(image) == "" {
		return adapter.Declaration{}, "", errors.New("external adapter image is required")
	}
	imageDigest, err = InspectImage(oci, image)
	if err != nil {
		return adapter.Declaration{}, "", fmt.Errorf("inspect external adapter image: %w", err)
	}
	random := make([]byte, 5)
	if _, err := rand.Read(random); err != nil {
		return adapter.Declaration{}, "", err
	}
	suffix := hex.EncodeToString(random)
	network := "botrange-adapter-probe-" + suffix
	container := "botrange-adapter-probe-" + suffix
	clientContainer := "botrange-adapter-client-" + suffix
	outputDir, err := os.MkdirTemp("", "botrange-adapter-declaration-")
	if err != nil {
		return adapter.Declaration{}, "", err
	}
	defer os.RemoveAll(outputDir)
	if err := os.Chmod(outputDir, 0o750); err != nil {
		return adapter.Declaration{}, "", err
	}
	declarationPath := filepath.Join(outputDir, "declaration.json")
	if err := os.WriteFile(declarationPath, nil, 0o640); err != nil {
		return adapter.Declaration{}, "", err
	}
	if err := command(oci, "network", "create", "--internal", network); err != nil {
		return adapter.Declaration{}, "", err
	}
	defer func() {
		if cleanupErr := cleanupAdapterProbe(oci, []string{clientContainer, container}, network); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	args := restrictedAdapterArgs(container, network, image)
	if err := command(oci, args...); err != nil {
		return adapter.Declaration{}, "", err
	}
	if err := waitContainer(ctx, oci, container); err != nil {
		return adapter.Declaration{}, "", err
	}
	adapterIP, err := inspectNetworkIP(oci, container, network)
	if err != nil {
		return adapter.Declaration{}, "", fmt.Errorf("inspect external adapter network address: %w", err)
	}
	adapterTarget, err := networkHostPort(adapterIP, adapterPort)
	if err != nil {
		return adapter.Declaration{}, "", err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	clientArgs := []string{"run", "--rm", "--name", clientContainer, "--network", network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.5", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m"}
	clientArgs = append(clientArgs, hostUserArgs(oci, uidgid)...)
	clientArgs = append(clientArgs, "--env", "HOME=/tmp", "-v", declarationPath+":/output/declaration.json", workerImage, "internal", "adapter-declare", "--address", adapterTarget, "--output", "/output/declaration.json")
	data, err := outputCommandContext(ctx, oci, clientArgs...)
	if err != nil {
		logs, _ := output(oci, "logs", container)
		return adapter.Declaration{}, "", fmt.Errorf("probe external adapter: %w: client=%s adapter=%s", err, strings.TrimSpace(data), strings.TrimSpace(logs))
	}
	encoded, err := os.ReadFile(declarationPath)
	if err != nil {
		return adapter.Declaration{}, "", err
	}
	declaration = adapter.Declaration{}
	if err := json.Unmarshal(encoded, &declaration); err != nil {
		return adapter.Declaration{}, "", fmt.Errorf("decode external adapter declaration: %w", err)
	}
	if declaration.Schema != "detector.v1" || declaration.ID == "" || declaration.Version == "" {
		return adapter.Declaration{}, "", errors.New("external adapter preflight returned an incomplete declaration")
	}
	return declaration, imageDigest, nil
}

func cleanupAdapterProbe(oci string, containers []string, network string) error {
	var failures []error
	for _, container := range containers {
		if err := command(oci, "rm", "-f", container); err != nil && !strings.Contains(err.Error(), "No such container") {
			failures = append(failures, err)
		}
	}
	if err := removeNetwork(oci, network); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func restrictedAdapterArgs(container, network, image string) []string {
	return []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "detector-adapter", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=128m", "--cpus=0.5", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--user", "65532:65532", "--env", "HOME=/tmp", "--env", "BOTRANGE_ADAPTER_LISTEN=0.0.0:" + adapterPort, image}
}
