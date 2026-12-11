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

	"github.com/webdecoy/botrange/internal/trafficadapter"
)

func ProbeTrafficAdapter(ctx context.Context, oci, workerImage, image string) (declaration trafficadapter.Declaration, imageDigest string, err error) {
	if strings.TrimSpace(image) == "" {
		return declaration, "", errors.New("traffic adapter image is required")
	}
	imageDigest, err = InspectImage(oci, image)
	if err != nil {
		return declaration, "", fmt.Errorf("inspect traffic adapter image: %w", err)
	}
	random := make([]byte, 5)
	if _, err := rand.Read(random); err != nil {
		return declaration, "", err
	}
	suffix := hex.EncodeToString(random)
	network := "botrange-traffic-adapter-probe-" + suffix
	container := "botrange-traffic-adapter-probe-" + suffix
	clientContainer := "botrange-traffic-adapter-client-" + suffix
	outputDir, err := os.MkdirTemp("", "botrange-traffic-adapter-declaration-")
	if err != nil {
		return declaration, "", err
	}
	defer os.RemoveAll(outputDir)
	if err := os.Chmod(outputDir, 0o750); err != nil {
		return declaration, "", err
	}
	declarationPath := filepath.Join(outputDir, "declaration.json")
	if err := os.WriteFile(declarationPath, nil, 0o640); err != nil {
		return declaration, "", err
	}
	if err := command(oci, "network", "create", "--internal", network); err != nil {
		return declaration, "", err
	}
	defer func() {
		if cleanupErr := cleanupAdapterProbe(oci, []string{clientContainer, container}, network); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	if err := command(oci, restrictedTrafficAdapterArgs(container, network, image)...); err != nil {
		return declaration, "", err
	}
	if err := waitContainer(ctx, oci, container); err != nil {
		return declaration, "", err
	}
	adapterIP, err := inspectNetworkIP(oci, container, network)
	if err != nil {
		return declaration, "", fmt.Errorf("inspect traffic adapter network address: %w", err)
	}
	adapterTarget, err := networkHostPort(adapterIP, "8084")
	if err != nil {
		return declaration, "", err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	clientArgs := []string{"run", "--rm", "--name", clientContainer, "--network", network, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m", "--cpus=0.5", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m"}
	clientArgs = append(clientArgs, hostUserArgs(oci, uidgid)...)
	clientArgs = append(clientArgs, "--env", "HOME=/tmp", "-v", declarationPath+":/output/declaration.json", workerImage, "internal", "challenge-adapter-declare", "--address", adapterTarget, "--output", "/output/declaration.json")
	data, err := outputCommandContext(ctx, oci, clientArgs...)
	if err != nil {
		logs, _ := output(oci, "logs", container)
		return declaration, "", fmt.Errorf("probe traffic adapter: %w: client=%s adapter=%s", err, strings.TrimSpace(data), strings.TrimSpace(logs))
	}
	encoded, err := os.ReadFile(declarationPath)
	if err != nil {
		return declaration, "", err
	}
	if err := json.Unmarshal(encoded, &declaration); err != nil {
		return declaration, "", fmt.Errorf("decode traffic adapter declaration: %w", err)
	}
	if err := trafficadapter.ValidateDeclaration(declaration); err != nil {
		return declaration, "", err
	}
	return declaration, imageDigest, nil
}

func restrictedTrafficAdapterArgs(container, network, image string) []string {
	return []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "traffic-adapter", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=128m", "--cpus=0.5", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--user", "65532:65532", "--env", "HOME=/tmp", image}
}
